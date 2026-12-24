@echo off
rem 毎日の確認と控え（Windows のタスク スケジューラから呼ぶ）
rem 登録の例:
rem   schtasks /Create /TN hashlog-daily /SC DAILY /ST 03:10 /TR "C:\hashlog\hashlog-daily.bat"
chcp 65001 > nul
setlocal
set PYTHONUTF8=1
set HASHLOG=py C:\hashlog\hashlog.py
set HASHLOG_DB=C:\app\audit.db
set HASHLOG_KEY_FILE=C:\hashlog-key\hashlog.key
set HASHLOG_ANCHOR=C:\hashlog-anchor\anchor.txt
set RESULT=C:\hashlog-anchor\last-result.txt

set ANCHOR_OPT=
if exist "%HASHLOG_ANCHOR%" set ANCHOR_OPT=--anchor "%HASHLOG_ANCHOR%"

%HASHLOG% verify "%HASHLOG_DB%" --key-file "%HASHLOG_KEY_FILE%" %ANCHOR_OPT% > "%RESULT%" 2>&1
if errorlevel 1 (
    rem 問題があるときは控えを進めない。イベントログにも残す
    eventcreate /T ERROR /ID 900 /L APPLICATION /SO hashlog /D "操作ログに問題があります。%RESULT% を確認してください" > nul
    exit /b 1
)
%HASHLOG% checkpoint "%HASHLOG_DB%" --key-file "%HASHLOG_KEY_FILE%" -o "%HASHLOG_ANCHOR%" > nul
