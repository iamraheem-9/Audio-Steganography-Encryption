@echo off
cd /d "%~dp0"
if not exist venv\Scripts\python.exe python -m venv venv || goto fail
venv\Scripts\python -m pip install -r backend\requirements.txt -r requirements-desktop.txt pyinstaller || goto fail
venv\Scripts\python -m PyInstaller --noconfirm --clean --windowed --name AudioSteganography ^
  --paths backend --paths backend\steganography --hidden-import audio_steganography --hidden-import pcm_audio ^
  --collect-all soundfile --collect-all _soundfile_data --collect-all av --collect-all reportlab ^
  --add-data "frontend;frontend" --add-data "assets;assets" desktop.py || goto fail
echo.
echo Done. Your app is in dist\AudioSteganography\AudioSteganography.exe
pause
exit /b 0
:fail
echo Build failed. Read the message above.
pause
exit /b 1
