@echo off
rem Opens the AI-Agent-WebLog-Hunt desktop window (needs Python 3.9+ with tkinter, included in the standard Windows installer).
py -3 "%~dp0hunt_gui.py" || python "%~dp0hunt_gui.py"
pause
