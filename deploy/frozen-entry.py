"""Entry point compiled into every native deployment package."""
import multiprocessing
import os
from pathlib import Path
import sys


if __name__ == "__main__":
    multiprocessing.freeze_support()
    root = Path(sys.executable).resolve().parent
    os.environ.setdefault("SPEARMINT_WEB_DIR", str(root / "web"))
    if sys.argv[1:2] == ["--internal-grove-updater"]:
        from spearmint.update_worker import main as update
        raise SystemExit(update(*sys.argv[2:]))
    if sys.argv[1:2] == ["--internal-finish-upgrade"]:
        from spearmint.release_retention import finish_upgrade
        raise SystemExit(finish_upgrade(root, sys.argv[2:]))
    if sys.argv[1:2] == ["--internal-windows-seed"]:
        from spearmint.windows_seed import command
        raise SystemExit(command(root, sys.argv[2:]))
    if sys.argv[1:2] == ["--internal-supervisor"]:
        from spearmint.native_process import supervise
        raise SystemExit(supervise(*sys.argv[2:]))
    if sys.argv[1:2] == ["--internal-workload-log"]:
        from spearmint.workload_log import launch
        raise SystemExit(launch(*sys.argv[2:]))
    if sys.argv[1:2] == ["--internal-terminal"]:
        from spearmint.terminal_host import login_shell
        raise SystemExit(login_shell())
    if sys.argv[1:2] == ["--internal-frp-supervisor"]:
        from spearmint.frp_runtime import supervise
        raise SystemExit(supervise(*sys.argv[2:]))
    if sys.argv[1:2] == ["--version"]:
        from importlib.metadata import version
        print("Spearmint " + version("spearmint-panel"))
        raise SystemExit(0)
    if sys.argv[1:2] == ["--verify-package"]:
        from spearmint.package_files import verify_command
        raise SystemExit(verify_command(Path(sys.executable), sys.argv[2:]))
    if sys.argv[1:2] == ["mesh"]:
        sys.argv.pop(1)
        from spearmint.peer.workstation import main
    else:
        from spearmint.cli import main
    raise SystemExit(main())
