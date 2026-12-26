@echo off
chcp 65001 >nul
cd /d "%~dp0"
echo 正在启动 星鉴网关（外置三因子登录验证站）...
echo 默认地址： http://127.0.0.1:4399
echo 	验证门户： http://127.0.0.1:4399/
echo 	管理后台： http://127.0.0.1:4399/admin
echo.
node server.js %*
pause
