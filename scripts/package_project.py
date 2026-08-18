import os
import zipfile
import sys


def main():
    project_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    output = os.path.join(os.path.dirname(project_root), "devsecops-zap-ci-pipeline.zip")

    exclusions = {"venv", "__pycache__", ".git", "reports", "*.pyc", ".idea", ".vscode"}

    with zipfile.ZipFile(output, "w", zipfile.ZIP_DEFLATED) as zf:
        for root, dirs, files in os.walk(project_root):
            dirs[:] = [d for d in dirs if d not in exclusions and not d.startswith(".")]
            for fname in files:
                if fname.endswith(".pyc"):
                    continue
                fpath = os.path.join(root, fname)
                arcname = os.path.relpath(fpath, project_root)
                zf.write(fpath, arcname)

    print("Package created: {}".format(output))


if __name__ == "__main__":
    main()
