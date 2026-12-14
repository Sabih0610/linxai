"""Explicit safe test groups; never discover archived attack/install scenarios."""
import argparse
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
GROUPS = {
    "offline": ["test_safety_regressions", "test_action_registry", "test_operations_service", "test_dev_environment", "test_gate_a", "test_broker", "test_application", "test_security_monitor", "test_security_warnings", "test_resources", "test_lake", "test_followups", "test_explain", "test_conflicts", "test_workflow_graph", "test_iot", "test_netconf_features", "test_discovery", "test_network_planner", "test_response_policy", "test_local_http", "test_workflows", "test_auth_voice", "test_candidate", "test_stability", "test_audit_records", "test_firewall", "test_desktop_render", "test_root_components", "test_voice_session", "test_conversation", "test_face_liveness", "test_face_preview", "test_face_challenge", "test_priority_policy", "test_remote_health", "test_autoblock",
                "test_fix_auth", "test_fix_cli", "test_fix_cli2", "test_fix_detect", "test_fix_detect2", "test_fix_detect3", "test_fix_detect4", "test_fix_detect5", "test_fix_detect6", "test_fix_detect7", "test_fix_devices", "test_fix_legacy", "test_fix_opscore",
                "test_fix_packaging", "test_fix_planner", "test_fix_planner2", "test_fix_planner3", "test_fix_planner4", "test_fix_planner5", "test_fix_rules", "test_fix_resources", "test_fix_sensor", "test_fix_ui", "test_windows_console", "test_windows_approval", "test_approval_coverage", "test_fix_atomic", "test_release_packaging", "tests.bypass_regressions"],
    "linux": ["tests.test_linux_integration", "tests.test_native_runtime", "tests.test_native_agent", "tests.test_native_workflows"],
    "privileged": ["tests.test_opt_in.PrivilegedTests"],
    "desktop": ["tests.test_opt_in.DesktopTests", "tests.test_desktop", "test_windows_console.ConsoleWindowTests", "test_windows_approval.ApprovalWindowTests", "test_approval_coverage.WindowTests"],
    "hardware": ["tests.test_opt_in.HardwareTests"],
    "model": ["tests.test_opt_in.RealModelTests"],
}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("group", choices=[*GROUPS, "all"], nargs="?", default="offline")
    args = parser.parse_args(argv)
    modules = [m for group in GROUPS.values() for m in group] if args.group == "all" else GROUPS[args.group]
    suite = unittest.defaultTestLoader.loadTestsFromNames(modules)
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    print(f"SUMMARY group={args.group} run={result.testsRun} skipped={len(result.skipped)} failures={len(result.failures)} errors={len(result.errors)}")
    return 0 if result.wasSuccessful() else 1


if __name__ == "__main__":
    raise SystemExit(main())
