# Packaging CyberShield AI Target Device as a Standalone Executable

If you want to run the Target Device simulator on a Windows or Linux laptop without installing Python beforehand, package it with **PyInstaller**.

## 1. Install PyInstaller

```bash
pip install pyinstaller
```

## 2. Build the Executable

From inside `target_app/`:

### Windows
```powershell
pyinstaller --onefile --name CyberShieldTarget --add-data "static;static" target.py
```

### Linux / macOS
```bash
pyinstaller --onefile --name CyberShieldTarget --add-data "static:static" target.py
```

> Note: Ensure `target.py` resolves `static/index.html` cleanly; when bundled with `--onefile`, `Path(__file__).resolve().parent` points inside PyInstaller's temporary `_MEIPASS` extraction directory where `--add-data` places `static/`.

## 3. Run the Packaged Binary

```bash
./dist/CyberShieldTarget --engine http://<ENGINE_IP>:8000 --id PC-DEMO-01 --role workstation
```
