@echo off
setlocal
:: N3XA Cross-Platform Command Line Wrapper (Windows)

:: Resolve Python executable (prefer local workspace .venv first)
if defined PYO3_PYTHON (
    set "PYTHON_EXE=%PYO3_PYTHON%"
) else if exist "%~dp0.venv\Scripts\python.exe" (
    set "PYTHON_EXE=%~dp0.venv\Scripts\python.exe"
) else if exist "%~dp0venv\Scripts\python.exe" (
    set "PYTHON_EXE=%~dp0venv\Scripts\python.exe"
) else (
    where py >nul 2>nul
    if %ERRORLEVEL% equ 0 (
        set "PYTHON_EXE=py"
    ) else (
        where python >nul 2>nul
        if %ERRORLEVEL% equ 0 (
            set "PYTHON_EXE=python"
        ) else (
            echo [!] Error: Python 3 is not installed or not in PATH.
            exit /b 1
        )
    )
)

"%PYTHON_EXE%" "%~dp0n3xa_cli.py" %*
exit /b %ERRORLEVEL%
