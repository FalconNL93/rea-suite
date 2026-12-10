"""`rea-suite perfetto` (the reports, the viewer's server) and `rea-suite mcp`, on traces built here the
way winrt's recorder writes them (src/record/perfetto.cpp: track events, a "recording" track with the
header, counters on tracks named "<channel> <name>"); no game bytes.

Opt-in: REA_PERFETTO_INTEGRATION=1 runs the real trace_processor_shell (tools.yml `perfetto`) and the
MCP server through bin/rea-suite; REA_PERFETTO_SAMPLE=<a .pftrace> also reads a real recording.
common/perfetto-ui.test.mjs is the viewer's headless browser test (REA_PERFETTO_UI_INTEGRATION=1).
"""

from __future__ import annotations

import http.client
import json
import os
import subprocess
import tempfile
import threading
import unittest
from functools import partial
from http.server import ThreadingHTTPServer
from pathlib import Path

from rea_suite import agents, mcp_server, perfetto, perfetto_serve
from rea_suite.perfetto import Result

ROOT = Path(__file__).resolve().parents[2]
INTEGRATION = os.environ.get("REA_PERFETTO_INTEGRATION") == "1"
SAMPLE = os.environ.get("REA_PERFETTO_SAMPLE")

# --- a recording as winrt writes it -----------------------------------------------------------


def varint(n: int) -> bytes:
    out = bytearray()
    n &= (1 << 64) - 1
    while True:
        byte = n & 0x7F
        n >>= 7
        out.append(byte | (0x80 if n else 0))
        if not n:
            return bytes(out)


def field(number: int, value: bytes | str | float) -> bytes:
    """One protobuf field: an int as a varint, bytes and str length-delimited, a float as a double."""
    if isinstance(value, float):
        import struct

        return varint(number << 3 | 1) + struct.pack("<d", value)
    if isinstance(value, int):
        return varint(number << 3) + varint(value)
    raw = value.encode() if isinstance(value, str) else value
    return varint(number << 3 | 2) + varint(len(raw)) + raw


SLICE_BEGIN, SLICE_END, INSTANT, COUNTER = 1, 2, 3, 4


class Recording:
    """Trace { repeated TracePacket packet = 1 }, the fields winrt uses: a TrackDescriptor (uuid 1,
    name 2, thread 4 {pid 1, tid 2, thread_name 5}, counter 8) and TrackEvents (type 9, track_uuid 11,
    categories 22, name 23, double_counter_value 44, debug_annotations 4 {name 10, string_value 6,
    int_value 4}). Each thread is its own sequence, its first packet clears the incremental state."""

    def __init__(self) -> None:
        self.packets: list[bytes] = []
        self.started: set[int] = set()
        self.next_uuid = 100

    def packet(self, seq: int, body: bytes, ts: int | None = None) -> None:
        out = field(10, seq) + body
        if ts is not None:
            out = field(8, ts) + out
        if seq not in self.started:
            self.started.add(seq)
            out += field(13, 1)  # SEQ_INCREMENTAL_STATE_CLEARED
        self.packets.append(field(1, out))

    def track(
        self, seq: int, name: str | None = None, tid: int | None = None, counter: bool = False
    ) -> int:
        self.next_uuid += 1
        desc = field(1, self.next_uuid)
        if name is not None:
            desc += field(2, name)
        if tid is not None:
            desc += field(4, field(1, 1) + field(2, tid) + field(5, name or f"t{tid}"))
        if counter:
            desc += field(8, b"")
        self.packet(seq, field(60, desc))
        return self.next_uuid

    def event(self, seq: int, ts: int, track: int, kind: int, name: str = "", category: str = "",
              args: dict | None = None, value: float | None = None) -> None:  # fmt: skip
        ev = field(9, kind) + field(11, track)
        if category:
            ev += field(22, category)
        if name:
            ev += field(23, name)
        for key, v in (args or {}).items():
            ann = field(10, key) + (field(4, v) if isinstance(v, int) else field(6, str(v)))
            ev += field(4, ann)
        if value is not None:
            ev += field(44, float(value))
        self.packet(seq, field(11, ev), ts)

    def span(
        self, seq: int, track: int, start: int, dur: int, name: str, category: str, args: dict
    ) -> None:
        self.event(seq, start, track, SLICE_BEGIN, name, category, args)
        self.event(seq, start + dur, track, SLICE_END)

    def bytes(self) -> bytes:
        return b"".join(self.packets)


MS = 1_000_000


def make_pftrace() -> bytes:
    """Ten frames of 16 ms with one of 120 ms (a shader compile inside it), the mouse's motion with
    a 400 ms gap, and the header winrt writes first."""
    rec = Recording()
    main, render = 1, 2
    header = rec.track(main, "recording")
    rec.event(main, 0, header, INSTANT, "recording",
              args={"version": 1, "trigger": "hotkey", "note": "test", "channels": "frame.times,input.mouse",
                    "window_ms": 60000})  # fmt: skip
    t_main = rec.track(main, "main", tid=11)
    t_render = rec.track(render, "render", tid=12)
    frames = rec.track(main, "frame.times frame_ms", counter=True)
    t = MS
    for i in range(10):
        dur = 120 * MS if i == 5 else 16 * MS
        rec.span(main, t_main, t, dur, "frame", "frame.phases", {"n": i})
        if i == 5:
            rec.span(
                render,
                t_render,
                t + 2 * MS,
                100 * MS,
                "build program",
                "render.shaders",
                {"name": "water"},
            )
        t += dur
        rec.event(main, t, frames, COUNTER, value=dur / MS)
    for at in (2, 3, 4, 404, 405):
        rec.event(main, at * MS, t_main, INSTANT, "motion", "input.mouse", {"dx": 1, "dy": 0})
    return rec.bytes()


# --- the trace processor's output -------------------------------------------------------------


class ParseTests(unittest.TestCase):
    def test_results_split_on_blank_lines_and_keep_types(self):
        text = '"a"\n\n"b","n","f","s"\n"x""y\nz","[NULL]",1.5,12\n'
        empty, second = perfetto.parse_csv_results(text)
        self.assertEqual(empty.columns, ["a"])
        self.assertEqual(empty.rows, [])
        self.assertEqual(second.columns, ["b", "n", "f", "s"])
        self.assertEqual(second.rows, [['x"y\nz', None, 1.5, 12]])

    def test_a_quoted_number_stays_a_string_and_a_bare_timestamp_stays_exact(self):
        (result,) = perfetto.parse_csv_results('"v","ts"\n"12",1765400000123456789\n')
        self.assertEqual(result.rows, [["12", 1765400000123456789]])

    def test_sql_text_doubles_quotes(self):
        self.assertEqual(perfetto.sql_text("it's"), "'it''s'")

    def test_percentile_is_nearest_rank(self):
        values = [float(v) for v in range(1, 101)]
        self.assertEqual(perfetto.percentile(values, 50), 50.0)
        self.assertEqual(perfetto.percentile(values, 99), 99.0)
        self.assertEqual(perfetto.percentile([7.0], 99.9), 7.0)


class FakeProcessor:
    """Answers each call with the next canned results; keeps the SQL."""

    def __init__(self, *answers: list[Result]):
        self.answers = list(answers)
        self.calls: list[str] = []

    def run(self, trace: Path, sql: str, max_rows: int = 0) -> list[Result]:
        self.calls.append(sql)
        return self.answers.pop(0)

    def version(self) -> str:
        return "v0.0"


class ReportTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.trace = Path(tmp.name) / "game_20261210_hitch.pftrace"
        self.trace.write_bytes(b"\0")

    def test_frames_gives_percentiles_and_the_worst_first(self):
        rows = [[float(i), 16.0] for i in range(99)] + [[99.0, 200.0]]
        tp = FakeProcessor([Result(["at_ms", "frame_ms"], rows)])
        out = perfetto.inspect(self.trace, "frames", tp=tp, limit=2)
        self.assertEqual(out["frames"]["count"], 100)
        self.assertEqual(out["frames"]["p50_ms"], 16.0)
        self.assertEqual(out["frames"]["max_ms"], 200.0)
        self.assertEqual(out["worst_frames"][0], {"at_ms": 99.0, "frame_ms": 200.0})
        self.assertEqual(len(out["worst_frames"]), 2)
        self.assertIn("'frame.times frame_ms'", tp.calls[0])
        self.assertTrue(out["untrusted_content"])
        self.assertEqual(out["evidence"]["sql"], tp.calls)

    def test_frames_without_the_counter_names_the_counters_there_are(self):
        tp = FakeProcessor([Result(["at_ms", "frame_ms"])], [Result(["name"], [["gpu ms"]])])
        out = perfetto.inspect(self.trace, "frames", tp=tp)
        self.assertNotIn("frames", out)
        self.assertIn("gpu ms", out["notes"][0])

    def test_hitches_group_what_ran_under_each_frame(self):
        frames = Result(["at_ms", "frame_ms"], [[16.0, 16.0], [32.0, 16.0], [152.0, 120.0]])
        cols = ["hitch_ts", "at_ms", "frame_ms", "name", "channel", "thread", "start_ms", "dur_ms"]
        during = Result(cols, [[9, 152.0, 120.0, "build program", "render.shaders", "render", 34.0, 100.0],
                               [9, 152.0, 120.0, "frame", "frame.phases", "main", 32.0, 120.0]])  # fmt: skip
        out = perfetto.inspect(self.trace, "hitches", tp=FakeProcessor([frames], [during]))
        self.assertEqual(out["rule"]["threshold_ms"], 50.0)
        (hitch,) = out["hitches"]
        self.assertEqual(hitch["frame_ms"], 120.0)
        self.assertEqual([d["name"] for d in hitch["during"]], ["build program", "frame"])

    def test_text_from_the_trace_is_made_printable(self):
        sql = Result(["name"], [["\x1b[31mred\u202e"]])
        out = perfetto.inspect(self.trace, "sql", tp=FakeProcessor([sql]), sql="select 1")
        self.assertEqual(out["results"][0]["rows"][0][0], "\\x1b[31mred\\u202e")

    def test_findings_beside_the_recording_are_read(self):
        self.trace.with_suffix(".findings.txt").write_text("warning 1.2 s: mouse gap 400 ms\n")
        out = perfetto.inspect(self.trace, "findings", tp=FakeProcessor())
        self.assertIn("mouse gap", out["findings"]["text"])

    def test_an_unknown_report_or_a_missing_file_is_refused(self):
        with self.assertRaises(perfetto.QueryError):
            perfetto.inspect(self.trace, "nope", tp=FakeProcessor())
        with self.assertRaises(perfetto.QueryError):
            perfetto.inspect(self.trace.with_name("gone.pftrace"), tp=FakeProcessor())


# --- the MCP server ---------------------------------------------------------------------------


def call(message: dict) -> dict | None:
    return mcp_server.handle(message, {t.name: t for t in mcp_server._tools()})


class McpTests(unittest.TestCase):
    def test_initialize_answers_the_clients_version_when_known(self):
        answer = call({"jsonrpc": "2.0", "id": 1, "method": "initialize",
                       "params": {"protocolVersion": "2024-11-05"}})  # fmt: skip
        self.assertEqual(answer["result"]["protocolVersion"], "2024-11-05")
        answer = call(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {"protocolVersion": "1999"},
            }
        )
        self.assertEqual(answer["result"]["protocolVersion"], mcp_server.PROTOCOL_VERSIONS[0])

    def test_tools_list_has_the_perfetto_tool_with_its_schema(self):
        (tool,) = call({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})["result"]["tools"]
        self.assertEqual(tool["name"], "inspect_perfetto_trace")
        self.assertEqual(tool["inputSchema"]["required"], ["path"])
        self.assertEqual(
            set(tool["inputSchema"]["properties"]["report"]["enum"]), set(perfetto.REPORTS)
        )

    def test_a_notification_gets_no_answer_and_an_unknown_method_an_error(self):
        self.assertIsNone(call({"jsonrpc": "2.0", "method": "notifications/initialized"}))
        self.assertEqual(
            call({"jsonrpc": "2.0", "id": 3, "method": "nope"})["error"]["code"], -32601
        )

    def test_a_refused_call_is_a_tool_error_not_a_protocol_error(self):
        for args in ({"path": "relative.pftrace"}, {"path": "/x.pftrace", "bogus": 1}):
            answer = call({"jsonrpc": "2.0", "id": 4, "method": "tools/call",
                           "params": {"name": "inspect_perfetto_trace", "arguments": args}})  # fmt: skip
            self.assertTrue(answer["result"]["isError"], args)

    def test_a_result_is_marked_as_the_targets_content(self):
        tool = mcp_server.Tool("t", "", {}, lambda args: {"x": 1})
        result = mcp_server.tool_result(tool, {})
        self.assertTrue(result["_meta"]["provenance"]["untrusted_content"])
        self.assertEqual(json.loads(result["content"][0]["text"]), {"x": 1})


class AgentRegistrationTests(unittest.TestCase):
    def test_claude_and_codex_get_remove_then_add_with_the_suite_launcher(self):
        remove, add = agents.suite_server_commands("claude_code")
        self.assertEqual(remove[:3], ["claude", "mcp", "remove"])
        self.assertEqual(add[-len(agents.SUITE_LAUNCHER) :], agents.SUITE_LAUNCHER)
        self.assertIn("rea-suite", add)
        self.assertIsNotNone(agents.suite_server_commands("codex"))

    def test_the_table_uses_rea_agents_client_names(self):
        # rea-agents reports claude_code and gemini_cli; "claude" skipped Claude Code without a word.
        self.assertIsNotNone(agents.suite_server_commands("gemini_cli"))
        self.assertIsNone(agents.suite_server_commands("claude"))

    def test_an_agent_without_mcp_add_gets_none(self):
        self.assertIsNone(agents.suite_server_commands("unknown-agent"))


# --- the viewer's server ----------------------------------------------------------------------


class Quiet(perfetto_serve.Handler):
    def log_message(self, format, *args):
        pass


class ServeTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        ui = Path(tmp.name) / "ui"
        (ui / "v1").mkdir(parents=True)
        (ui / "index.html").write_text("<html><head><title>x</title></head></html>")
        (ui / "v1" / "engine.wasm").write_bytes(b"\0asm")
        self.trace = Path(tmp.name) / "rec.pftrace"
        self.trace.write_bytes(b"trace")
        (Path(tmp.name) / "secret.txt").write_text("no")
        handler = partial(Quiet, directory=str(ui), trace=self.trace, public_port=10000)
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
        self.port = self.server.server_address[1]
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)

    def get(self, path: str, host: str = "perfetto.localhost:10000") -> http.client.HTTPResponse:
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        self.addCleanup(conn.close)
        conn.request("GET", path, headers={"Host": host})
        return conn.getresponse()

    def test_index_runs_the_defaults_first_under_a_self_only_policy(self):
        r = self.get("/")
        body = r.read().decode()
        self.assertEqual(r.status, 200)
        self.assertIn(f'<head>\n  <script src="{perfetto_serve.DEFAULTS_PATH}">', body)
        csp = r.getheader("Content-Security-Policy")
        self.assertIn("default-src 'self'", csp)
        self.assertIn(
            "connect-src 'self' blob: data: http://127.0.0.1:9001 ws://127.0.0.1:9001", csp
        )
        self.assertNotIn("google", csp)
        defaults = self.get(perfetto_serve.DEFAULTS_PATH).read()
        self.assertIn(b"analyticsEnable = false", defaults)

    def test_wasm_goes_out_as_application_wasm(self):
        r = self.get("/v1/engine.wasm")
        self.assertEqual(r.getheader("Content-Type"), "application/wasm")
        self.assertEqual(r.read(), b"\0asm")

    def test_localhost_and_127_0_0_1_are_sent_to_perfetto_localhost(self):
        for host in ("127.0.0.1:10000", "localhost:10000", "[::1]:10000"):
            r = self.get("/#x", host)
            self.assertEqual(r.status, 302, host)
            self.assertTrue(r.getheader("Location").startswith("http://perfetto.localhost:10000/"))

    def test_another_host_or_port_is_refused(self):
        for host in ("evil.example:10000", "perfetto.localhost:9999", ""):
            self.assertEqual(self.get("/", host).status, 421, host)

    def test_only_the_one_trace_is_served(self):
        self.assertEqual(self.get("/trace/rec.pftrace").read(), b"trace")
        self.assertEqual(self.get("/trace/secret.txt").status, 404)
        self.assertEqual(self.get("/trace/..%2Fsecret.txt").status, 404)
        self.assertEqual(self.get("/../secret.txt").status, 404)

    def test_the_trace_url_opens_it_from_the_same_origin(self):
        self.assertEqual(
            perfetto_serve.trace_url(10000, "a b.pftrace"),
            "http://perfetto.localhost:10000/#!/?url=http://perfetto.localhost:10000/trace/a%20b.pftrace",
        )

    def test_the_container_is_published_on_loopback_only_and_read_only(self):
        cmd = perfetto.docker_command(Path("/ui"), self.trace, 10000)
        self.assertIn("127.0.0.1:10000:8080", cmd)
        self.assertIn("--read-only", cmd)
        self.assertIn(f"{self.trace}:/trace/rec.pftrace:ro", cmd)


class PinTests(unittest.TestCase):
    def test_the_ui_and_the_trace_processor_are_one_release_and_the_ui_test_ran_on_it(self):
        import yaml

        tools = yaml.safe_load((ROOT / "common" / "tools.yml").read_text())["tools"]
        version = tools["perfetto"]["version"]
        self.assertEqual(tools["perfetto-ui"]["version"], version)
        # Moving the pin means running common/perfetto-ui.test.mjs again and saying so in the README.
        self.assertIn(f"with {version}, local and in Docker", (ROOT / "README.md").read_text())


# --- the real trace processor (opt-in) --------------------------------------------------------


@unittest.skipUnless(INTEGRATION, "REA_PERFETTO_INTEGRATION=1 runs trace_processor_shell")
class IntegrationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory(dir=ROOT / "work")
        cls.trace = Path(cls.tmp.name) / "game_20261210_hitch.pftrace"
        cls.trace.write_bytes(make_pftrace())

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def test_summary_reads_winrts_header_threads_channels_and_counters(self):
        out = perfetto.inspect(self.trace)
        self.assertEqual(out["recording"]["trigger"], "hotkey")
        self.assertEqual(out["recording"]["window_ms"], "60000")
        self.assertEqual({t["name"] for t in out["threads"]}, {"main", "render"})
        self.assertEqual({c["channel"] for c in out["channels"]},
                         {"frame.phases", "render.shaders", "input.mouse"})  # fmt: skip
        self.assertEqual(out["counters"][0]["track"], "frame.times frame_ms")
        self.assertTrue(out["evidence"]["tool"].startswith("trace_processor_shell v"))

    def test_hitches_find_the_shader_compile_on_the_other_thread(self):
        out = perfetto.inspect(self.trace, "hitches")
        (hitch,) = out["hitches"]
        self.assertEqual(hitch["frame_ms"], 120.0)
        names = {(d["name"], d["thread"]) for d in hitch["during"]}
        self.assertIn(("build program", "render"), names)

    def test_input_finds_the_motion_gap(self):
        (gap,) = perfetto.inspect(self.trace, "input")["input"]["gaps"]
        self.assertEqual(gap["gap_ms"], 400.0)

    def test_events_lists_a_channels_fields_in_a_range(self):
        out = perfetto.inspect(self.trace, "events", channel="render.*", start_ms=50, end_ms=200)
        (event,) = out["events"]
        self.assertEqual(event["name"], "build program")
        self.assertIn("name=water", event["fields"])

    def test_a_bad_query_says_what_failed(self):
        with self.assertRaisesRegex(perfetto.QueryError, "no such table"):
            perfetto.inspect(self.trace, "sql", sql="select * from nosuch")

    def test_an_agent_gets_a_summary_through_rea_suite_mcp(self):
        lines = [
            {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18"}},
            {"jsonrpc": "2.0", "method": "notifications/initialized"},
            {"jsonrpc": "2.0", "id": 2, "method": "tools/call",
             "params": {"name": "inspect_perfetto_trace", "arguments": {"path": str(self.trace)}}},
        ]  # fmt: skip
        done = subprocess.run(
            [str(ROOT / "bin" / "rea-suite"), "mcp"],
            input="".join(json.dumps(m) + "\n" for m in lines),
            capture_output=True, text=True, timeout=300, check=True, cwd="/",
        )  # fmt: skip
        answers = [json.loads(line) for line in done.stdout.splitlines()]
        self.assertEqual([a["id"] for a in answers], [1, 2])
        result = answers[1]["result"]
        self.assertFalse(result["isError"], result)
        self.assertEqual(result["structuredContent"]["recording"]["trigger"], "hotkey")
        self.assertTrue(result["_meta"]["provenance"]["untrusted_content"])

    @unittest.skipUnless(SAMPLE, "REA_PERFETTO_SAMPLE=<a .pftrace> reads a real recording")
    def test_a_real_recording_has_a_summary(self):
        out = perfetto.inspect(Path(SAMPLE))
        self.assertIsNotNone(out["bounds"])


if __name__ == "__main__":
    unittest.main()
