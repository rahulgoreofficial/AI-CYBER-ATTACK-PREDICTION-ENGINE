# Packaging CyberShield AI Attacker Simulator as a Standalone Executable

If you want to run the Attacker Simulator on a demo laptop without pre-installing Python, bundle it using **PyInstaller**.

## 1. Install PyInstaller

```bash
pip install pyinstaller
```

## 2. Build the Executable

From inside `attacker_app/`:

### Windows
```powershell
pyinstaller --onefile --name CyberShieldAttacker --add-data "static;static" attacker.py
```

### Linux / macOS
```bash
pyinstaller --onefile --name CyberShieldAttacker --add-data "static:static" attacker.py
```

## 3. Run the Packaged Binary

```bash
./dist/CyberShieldAttacker --engine http://<ENGINE_IP>:8000 --victim http://<TARGET_IP>:9001
```
