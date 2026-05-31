@echo off
REM 验证1分钟K线数据量 - Windows运行脚本
REM 使用方法：双击运行或在PowerShell中执行

echo ============================================================
echo 验证1分钟K线数据量 (period=1 过滤)
echo ============================================================
echo.

REM 检查Python
python --version 2>NUL
if errorlevel 1 (
    echo 错误: 未找到Python
    echo 请安装Python或确保python命令可用
    pause
    exit /b 1
)

REM 检查pymem
python -c "import pymem" 2>NUL
if errorlevel 1 (
    echo 安装 pymem...
    pip install pymem
)

REM 运行验证脚本
echo.
echo 运行验证脚本...
echo ============================================================
echo.

python tools\data_export\verify_1min_count.py

echo.
echo ============================================================
echo 完成!
pause