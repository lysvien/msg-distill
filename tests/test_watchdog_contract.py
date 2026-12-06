import json
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

REPO_DIR = Path(__file__).resolve().parent.parent
START_PS1 = REPO_DIR / "start_collector.ps1"
WATCHDOG_PS1 = REPO_DIR / "deploy" / "watchdog_collector.ps1"
WIN_PS51 = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"


class WatchdogContractTests(unittest.TestCase):
    def test_powershell_scripts_are_utf8_bom_pure_ascii_crlf(self):
        for script_path in (START_PS1, WATCHDOG_PS1):
            raw = script_path.read_bytes()
            self.assertTrue(raw.startswith(b"\xef\xbb\xbf"), f"{script_path.name} missing UTF-8 BOM")
            body = raw[3:]
            # Pure ASCII guarantees identical parsing under PowerShell 5.1 regardless of system codepage
            body.decode("ascii")
            self.assertIn(b"\r\n", body, f"{script_path.name} must use CRLF")

    def test_supervisor_and_watchdog_enforce_collector_pid_and_cmdline_verification(self):
        start_text = START_PS1.read_text(encoding="utf-8-sig")
        wd_text = WATCHDOG_PS1.read_text(encoding="utf-8-sig")

        # start_collector.ps1 records collector_pid and stops collectorProc in finally
        self.assertIn("collector_pid", start_text)
        self.assertIn("Stop-StaleCollector", start_text)
        self.assertIn("WaitForExit(5000)", start_text)

        # watchdog verifies full CommandLine via Win32_Process, kills children recursively, and sweeps orphan collector.py
        self.assertIn("Win32_Process", wd_text)
        self.assertIn("Test-CommandLineMatch", wd_text)
        self.assertIn("Stop-VerifiedChildrenRecursive", wd_text)
        self.assertIn("collector.py", wd_text)
        self.assertIn("start_collector.ps1", wd_text)
        self.assertTrue((REPO_DIR / "deploy" / "run_hidden.vbs").exists(), "deploy/run_hidden.vbs must exist")
        self.assertIn("run_hidden.vbs", wd_text)
        self.assertIn("tunnel_backoff", wd_text)

    @unittest.skipUnless(sys.platform == "win32", "Windows PowerShell 5.1 parser check runs on Windows")
    def test_windows_powershell_51_ast_zero_syntax_errors(self):
        for script_path in (START_PS1, WATCHDOG_PS1):
            cmd = (
                "$errs = $null; "
                f"[void][System.Management.Automation.Language.Parser]::ParseFile('{script_path}', [ref]$null, [ref]$errs); "
                "if ($errs.Count -gt 0) { $errs | ForEach-Object { Write-Error $_.Message }; exit 1 }"
            )
            res = subprocess.run(
                [WIN_PS51, "-NoProfile", "-Command", cmd],
                capture_output=True,
                text=True,
                timeout=20,
                check=False,
            )
            self.assertEqual(res.returncode, 0, f"PS 5.1 parse error in {script_path.name}: {res.stderr}")

    @unittest.skipUnless(sys.platform == "win32", "Windows hung-supervisor + live-python integration test runs on Windows")
    def test_windows_watchdog_kills_hung_supervisor_and_live_child_python(self):
        """Simulate a hung supervisor PowerShell with a live child collector.py and verify watchdog kills BOTH."""
        with tempfile.TemporaryDirectory(prefix="msg_distill_wd_") as tmp:
            fake_repo = Path(tmp)
            (fake_repo / "logs").mkdir(parents=True)
            fake_collector = fake_repo / "collector.py"
            fake_collector.write_text("import time\ntime.sleep(300)\n", encoding="utf-8")
            fake_start = fake_repo / "start_collector.ps1"
            fake_start.write_text(
                f"$p = Start-Process -FilePath '{sys.executable}' -ArgumentList '\"{fake_collector}\"' -PassThru -WindowStyle Hidden\n"
                f"$obj = @{{ supervisor_pid = $PID; ssh_pid = 0; collector_pid = $p.Id; heartbeat_epoch = 1; repo_dir = '{fake_repo}' }}\n"
                f"($obj | ConvertTo-Json -Compress) | Set-Content -Path '{fake_repo / 'logs' / 'collector_supervisor.json'}' -Encoding ASCII\n"
                "Start-Sleep -Seconds 300\n",
                encoding="utf-8-sig",
            )

            sup = subprocess.Popen(
                [WIN_PS51, "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(fake_start)],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            state_file = fake_repo / "logs" / "collector_supervisor.json"
            try:
                deadline = time.time() + 15
                while not state_file.exists() and time.time() < deadline:
                    time.sleep(0.2)
                self.assertTrue(state_file.exists(), "Simulated hung supervisor did not write state file")
                st = json.loads(state_file.read_text(encoding="ascii"))
                col_pid = int(st["collector_pid"])
                self.assertGreater(col_pid, 0)

                # Run real watchdog_collector.ps1 with -NoRestart and an unreachable health URL
                wd_res = subprocess.run(
                    [
                        WIN_PS51,
                        "-NoProfile",
                        "-ExecutionPolicy",
                        "Bypass",
                        "-File",
                        str(WATCHDOG_PS1),
                        "-NoRestart",
                        "-OverrideRepoDir",
                        str(fake_repo),
                        "-OverrideHealthUrl",
                        "http://127.0.0.1:1/health/live",
                    ],
                    capture_output=True,
                    text=True,
                    timeout=30,
                    check=False,
                )
                self.assertEqual(wd_res.returncode, 0, f"Watchdog failed: {wd_res.stderr}")

                # Both hung supervisor PowerShell and child collector.py must be dead
                self.assertIsNotNone(sup.poll(), "Hung supervisor PowerShell was not terminated")
                check_child = subprocess.run(
                    [WIN_PS51, "-NoProfile", "-Command", f"if (Get-Process -Id {col_pid} -ErrorAction SilentlyContinue) {{ exit 1 }} else {{ exit 0 }}"],
                    capture_output=True,
                    timeout=10,
                    check=False,
                )
                self.assertEqual(check_child.returncode, 0, f"Child collector.py PID={col_pid} survived watchdog cleanup")
            finally:
                if sup.poll() is None:
                    sup.terminate()

    @unittest.skipUnless(sys.platform == "win32", "Windows tunnel_backoff grace integration test runs on Windows")
    def test_windows_watchdog_defers_restart_when_tunnel_backoff_and_heartbeat_fresh(self):
        """Watchdog must NOT kill start_collector.ps1 when supAlive + hbFresh + phase=tunnel_backoff."""
        with tempfile.TemporaryDirectory(prefix="msg_distill_backoff_") as tmp:
            fake_repo = Path(tmp)
            (fake_repo / "logs").mkdir(parents=True)
            fake_start = fake_repo / "start_collector.ps1"
            state_file = fake_repo / "logs" / "collector_supervisor.json"
            fake_start.write_text(
                "$epoch = [int][DateTimeOffset]::UtcNow.ToUnixTimeSeconds()\n"
                f"$obj = @{{ supervisor_pid = $PID; ssh_pid = 0; collector_pid = 0; heartbeat_epoch = $epoch; phase = 'tunnel_backoff'; repo_dir = '{fake_repo}' }}\n"
                f"($obj | ConvertTo-Json -Compress) | Set-Content -Path '{state_file}' -Encoding UTF8\n"
                "Start-Sleep -Seconds 60\n",
                encoding="utf-8-sig",
            )

            sup = subprocess.Popen(
                [WIN_PS51, "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(fake_start)],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            try:
                deadline = time.time() + 15
                while not state_file.exists() and time.time() < deadline:
                    time.sleep(0.2)
                self.assertTrue(state_file.exists(), "Simulated tunnel_backoff supervisor did not write state file")

                wd_res = subprocess.run(
                    [
                        WIN_PS51,
                        "-NoProfile",
                        "-ExecutionPolicy",
                        "Bypass",
                        "-File",
                        str(WATCHDOG_PS1),
                        "-NoRestart",
                        "-OverrideRepoDir",
                        str(fake_repo),
                        "-OverrideHealthUrl",
                        "http://127.0.0.1:1/health/live",
                    ],
                    capture_output=True,
                    text=True,
                    timeout=30,
                    check=False,
                )
                self.assertEqual(wd_res.returncode, 0, f"Watchdog failed: {wd_res.stderr}")
                self.assertIsNone(sup.poll(), "Watchdog wrongly killed supervisor during fresh tunnel_backoff")
            finally:
                if sup.poll() is None:
                    sup.terminate()

    @unittest.skipUnless(sys.platform == "win32", "Windows wscript.exe 0-arg launch test runs on Windows")
    def test_windows_run_hidden_vbs_works_with_zero_args(self):
        """run_hidden.vbs must launch sibling watchdog_collector.ps1 even with 0 CLI arguments."""
        with tempfile.TemporaryDirectory(prefix="msg_distill_vbs_") as tmp:
            tmp_dir = Path(tmp)
            vbs_copy = tmp_dir / "run_hidden.vbs"
            vbs_copy.write_bytes((REPO_DIR / "deploy" / "run_hidden.vbs").read_bytes())
            marker = tmp_dir / "marker.txt"
            dummy_wd = tmp_dir / "watchdog_collector.ps1"
            dummy_wd.write_text(
                f"Set-Content -Path '{marker}' -Value 'ok' -NoNewline -Encoding UTF8\n",
                encoding="utf-8-sig",
            )
            res = subprocess.run(
                ["wscript.exe", "//B", "//Nologo", str(vbs_copy)],
                capture_output=True,
                text=True,
                timeout=15,
                check=False,
            )
            self.assertEqual(res.returncode, 0, f"wscript failed: {res.stderr}")
            deadline = time.time() + 10
            while not marker.exists() and time.time() < deadline:
                time.sleep(0.2)
            self.assertTrue(marker.exists(), "run_hidden.vbs with 0 args did not launch sibling watchdog_collector.ps1")
            self.assertEqual(marker.read_text(encoding="utf-8-sig").strip(), "ok")


if __name__ == "__main__":
    unittest.main()
