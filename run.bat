@echo off
setlocal
cd /d "%~dp0"

set "PY_EXE="
if exist "%LOCALAPPDATA%\Python\bin\python.exe" set "PY_EXE=%LOCALAPPDATA%\Python\bin\python.exe"

if not defined PY_EXE (
    for /f "usebackq delims=" %%P in (`powershell -NoProfile -Command "Get-Command python -All -ErrorAction SilentlyContinue | Where-Object { $_.Source -notmatch 'msys64|WindowsApps' } | Select-Object -First 1 -ExpandProperty Source"`) do (
        set "PY_EXE=%%P"
    )
)

if not defined PY_EXE (
    echo [ERROR] Official Windows Python not found. MSYS2 Python is skipped on purpose.
    pause
    exit /b 1
)

echo Using Python: "%PY_EXE%"

if not exist ".venv\Scripts\python.exe" (
    echo [INFO] Creating .venv...
    "%PY_EXE%" -m venv .venv
    if errorlevel 1 (
        pause
        exit /b 1
    )
    ".venv\Scripts\python.exe" -m pip install --upgrade pip
    if exist "requirements.txt" (
        ".venv\Scripts\python.exe" -m pip install -r requirements.txt
    )
)

if not exist "phishing_model.joblib" (
    if exist "train.py" (
        echo [INFO] phishing_model.joblib not found. Running train.py...
        ".venv\Scripts\python.exe" train.py
        if errorlevel 1 (
            pause
            exit /b 1
        )
    )
)

echo [INFO] Launching Streamlit app...
".venv\Scripts\python.exe" -m streamlit run app.py
pause