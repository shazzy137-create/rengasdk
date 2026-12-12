import sys
import win32com.client


def main() -> int:
    try:
        app = win32com.client.Dispatch("Renga.Application.1")
        version = app.Version
        print(
            f"Renga COM OK: version {version.Major}.{version.Minor}.{version.Patch}.{version.BuildNumber}"
        )
        project = app.Project
        if project is not None:
            print(f"Open project: {project.FilePath or '(unsaved project)'}")
        else:
            print("Renga is connected, no project is currently open.")
        return 0
    except Exception as exc:
        print(f"Renga COM connection failed: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
