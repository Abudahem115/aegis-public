@echo off
title AEGis Live Demo Web Application
cd /d "C:\Projects\aegis\defense-demo-unrepaired-2026-10-02\large-real-projects\flask-2.3.3-cwe79-89-330-772\examples\tutorial"
echo ===================================================
echo  Starting Flask Web Application (Live Demo)
echo ===================================================
python -m flask --app flaskr init-db
echo.
echo Server running at: http://127.0.0.1:5000
echo Vulnerable XSS route: http://127.0.0.1:5000/aegis-demo/greeting?name=^<script^>alert('HACKED!')^</script^>
echo.
echo Press Ctrl+C to stop the server.
echo ===================================================
python -m flask --app flaskr run --port 5000
