@echo off
setlocal
:: N3XA Cross-Platform Command Line Wrapper (Windows)

:: Resolve Python executable
if defined PYO3_PYTHON (
    set "PYTHON_EXE=%PYO3_PYTHON%"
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
