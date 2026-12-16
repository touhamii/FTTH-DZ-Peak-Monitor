@echo off
setlocal enabledelayedexpansion
set PYTHONUTF8=1
cd /d "%~dp0"
title FTTH-DZ Peak Monitor v1.1

set "C_RST="
set "C_BLD="
set "C_DIM="
set "C_RED="
set "C_GRN="
set "C_YLW="
set "C_CYN="
set "USE_ANSI=0"
if defined WT_SESSION set "USE_ANSI=1"
if defined TERM_PROGRAM set "USE_ANSI=1"
if /i "!ConEmuANSI!"=="ON" set "USE_ANSI=1"
if not "!USE_ANSI!"=="1" goto :after_colors
for /F %%a in ('echo prompt $E ^| cmd') do set "ESC=%%a"
set "C_RST=!ESC![0m"
set "C_BLD=!ESC![1m"
set "C_DIM=!ESC![90m"
set "C_RED=!ESC![91m"
set "C_GRN=!ESC![92m"
set "C_YLW=!ESC![93m"
set "C_CYN=!ESC![96m"
:after_colors

set "SCRIPT_DIR=%~dp0"
set "IS_ZIP_TEMP=0"
if /i not "!SCRIPT_DIR:\Temp\Temp=!"=="!SCRIPT_DIR!" set "IS_ZIP_TEMP=1"
if /i not "!SCRIPT_DIR:Temp1_=!"=="!SCRIPT_DIR!" set "IS_ZIP_TEMP=1"
if not "!IS_ZIP_TEMP!"=="1" goto :check_py
echo.
echo !C_BLD!!C_RED![ERROR]!C_RST! Opened inside a ZIP preview window!
echo Please RIGHT-CLICK the ZIP, click "Extract All...", then run start_monitor.bat.
echo.
echo !C_BLD!!C_RED![ERREUR]!C_RST! Lance directement dans l'apercu ZIP !
echo Faites CLIC DROIT sur le ZIP, "Extraire tout...", puis lancez start_monitor.bat.
echo.
pause
exit /b 1

:check_py
set "PY_MODE="
if exist "%~dp0app\runtime\python.exe" (
    set "PY_MODE=EMBED"
    goto :load_lang
)
where py >nul 2>&1
if !errorlevel!==0 (
    set "PY_MODE=PY"
    goto :load_lang
)
where python >nul 2>&1
if !errorlevel!==0 (
    set "PY_MODE=PYTHON"
    goto :load_lang
)

echo.
echo !C_BLD!!C_RED![ERROR]!C_RST! Python 3 runtime not found.
echo Download the Portable Release ZIP from Releases (not "Code / Download ZIP"):
echo   !C_CYN!https://github.com/touhamii/FTTH-DZ-Peak-Monitor/releases/latest!C_RST!
echo.
echo !C_BLD!!C_RED![ERREUR]!C_RST! Moteur Python 3 introuvable.
echo Telechargez la version Portable ZIP depuis la page Releases :
echo   !C_CYN!https://github.com/touhamii/FTTH-DZ-Peak-Monitor/releases/latest!C_RST!
echo.
pause
exit /b 1

:load_lang
set "LANG_FILE=%~dp0app\.ui_lang"
set "ALERT_FILE=%~dp0app\.peak_alert"
set "PROFILE_FILE=%~dp0participant.json"
set "SKIPPED_SETUP=0"
set "PEAK_ALERT=0"
set "UPDATE_CHECKED=0"
set "UPDATE_VER="
set "UI_LANG="
if exist "!LANG_FILE!" (
    for /f "usebackq tokens=1 delims= " %%L in ("!LANG_FILE!") do set "UI_LANG=%%L"
)
if /i "!UI_LANG!"=="fr" set "UI_LANG=fr"
if /i "!UI_LANG!"=="en" set "UI_LANG=en"
if not "!UI_LANG!"=="fr" if not "!UI_LANG!"=="en" set "UI_LANG="

:check_args
if not "%~1"=="" (
    if "!UI_LANG!"=="" set "UI_LANG=en"
    if /i "%~1"=="--start" goto :run_monitor
    if /i "%~1"=="--report" goto :run_report
    if /i "%~1"=="--export" goto :run_export
    if /i "%~1"=="--setup" goto :run_setup
    goto :run_monitor_args
)

if "!UI_LANG!"=="" goto :select_lang
if not exist "!PROFILE_FILE!" goto :first_run_setup
goto :menu

:select_lang
cls
echo !C_DIM!========================================================================!C_RST!
echo   !C_BLD!!C_CYN!FTTH-DZ PEAK MONITOR v1.1!C_RST!  !C_DIM!-  Language / Langue!C_RST!
echo !C_DIM!========================================================================!C_RST!
echo.
if not "!UI_LANG!"=="" goto :select_lang_change
echo   !C_BLD!!C_GRN![1] English!C_RST!    !C_DIM!(Default - ENTER)!C_RST!
echo   !C_BLD![2]!C_RST! Francais
echo   !C_DIM![0] Exit / Quitter!C_RST!
echo.
echo !C_DIM!========================================================================!C_RST!
set "LANG_CHOICE="
set /p "LANG_CHOICE=Choice / Choix [1-2] : "
if "!LANG_CHOICE!"=="" set "LANG_CHOICE=1"
if "!LANG_CHOICE!"=="0" exit /b 0
goto :select_lang_apply

:select_lang_change
echo   !C_BLD![1]!C_RST! English
echo   !C_BLD![2]!C_RST! Francais
if /i "!UI_LANG!"=="fr" goto :select_lang_change_fr
echo   !C_DIM![0] Back  (ENTER = keep)!C_RST!
echo.
echo !C_DIM!========================================================================!C_RST!
set "LANG_CHOICE="
set /p "LANG_CHOICE=Choice [1-2] : "
goto :select_lang_change_check

:select_lang_change_fr
echo   !C_DIM![0] Retour  (ENTREE = garder)!C_RST!
echo.
echo !C_DIM!========================================================================!C_RST!
set "LANG_CHOICE="
set /p "LANG_CHOICE=Choix [1-2] : "

:select_lang_change_check
if "!LANG_CHOICE!"=="" goto :menu
if "!LANG_CHOICE!"=="0" goto :menu

:select_lang_apply
if "!LANG_CHOICE!"=="1" (
    set "UI_LANG=en"
    goto :save_lang
)
if "!LANG_CHOICE!"=="2" (
    set "UI_LANG=fr"
    goto :save_lang
)
goto :select_lang

:save_lang
if exist "%~dp0app" (
    >"!LANG_FILE!" echo !UI_LANG!
)
if not exist "!PROFILE_FILE!" if not "!SKIPPED_SETUP!"=="1" goto :first_run_setup
goto :menu

:first_run_setup
cls
call :exec_py "%~dp0app\ping_monitor.py" --setup-only --first-run --lang !UI_LANG!
set "RC=!errorlevel!"
if "!RC!"=="11" (
    set "UI_LANG="
    if exist "!LANG_FILE!" del /q "!LANG_FILE!" >nul 2>&1
    goto :select_lang
)
if "!RC!"=="10" (
    set "SKIPPED_SETUP=1"
    goto :menu
)
goto :menu

:menu
call :check_update_once
cls
set "PEAK_ALERT=0"
if exist "!ALERT_FILE!" (
    for /f "usebackq tokens=1 delims= " %%A in ("!ALERT_FILE!") do set "PEAK_ALERT=%%A"
)
if not "!PEAK_ALERT!"=="1" set "PEAK_ALERT=0"
if /i "!UI_LANG!"=="fr" goto :menu_fr

echo !C_DIM!========================================================================!C_RST!
echo   !C_BLD!!C_CYN!FTTH-DZ PEAK MONITOR v1.1!C_RST!  !C_DIM!(Algerie Telecom FTTH)!C_RST!
echo !C_DIM!========================================================================!C_RST!
echo.
echo   !C_BLD!!C_GRN![1] Start Peak-Hour Monitor!C_RST!        !C_DIM!(ENTER - default)!C_RST!
echo   !C_BLD![2]!C_RST! Open HTML Report               !C_DIM!(works while running)!C_RST!
echo   !C_BLD![3]!C_RST! Export Share ZIP               !C_DIM!(privacy-safe, Telegram)!C_RST!
if exist "!PROFILE_FILE!" goto :menu_en_has_prof
echo   !C_BLD![4]!C_RST! Set Wilaya / Speed / Offer     !C_DIM!(optional profile)!C_RST!
goto :menu_en_tail
:menu_en_has_prof
echo   !C_BLD![4]!C_RST! Change Wilaya / Speed / Offer  !C_DIM!(optional profile)!C_RST!
:menu_en_tail
echo   !C_BLD![5]!C_RST! Change Language                !C_DIM!(English / Francais)!C_RST!
if "!PEAK_ALERT!"=="1" goto :menu_en_alert_on
echo   !C_BLD![6]!C_RST! Peak Sound Alert !C_DIM![Beta: OFF]   (chime on peak start/end)!C_RST!
goto :menu_en_end
:menu_en_alert_on
echo   !C_BLD![6]!C_RST! Peak Sound Alert !C_BLD!!C_GRN![Beta: ON]!C_RST!    !C_DIM!(chime on peak start/end)!C_RST!
:menu_en_end
echo   !C_DIM![0] Exit!C_RST!
if "!UPDATE_VER!"=="" goto :menu_en_noupd
echo.
echo   !C_BLD!!C_YLW![U] Update available: v!UPDATE_VER!!C_RST!  !C_DIM!(open download page)!C_RST!
:menu_en_noupd
echo.
echo   !C_YLW!Tip: Use Ethernet if possible and turn OFF VPN / WARP.!C_RST!
echo !C_DIM!========================================================================!C_RST!
set "CHOICE="
set /p "CHOICE=Choice [1-6] (or ENTER) : "
goto :dispatch_choice

:menu_fr
echo !C_DIM!========================================================================!C_RST!
echo   !C_BLD!!C_CYN!FTTH-DZ PEAK MONITOR v1.1!C_RST!  !C_DIM!(FTTH Algerie Telecom)!C_RST!
echo !C_DIM!========================================================================!C_RST!
echo.
echo   !C_BLD!!C_GRN![1] Demarrer la surveillance!C_RST!       !C_DIM!(ENTREE - par defaut)!C_RST!
echo   !C_BLD![2]!C_RST! Ouvrir le rapport HTML         !C_DIM!(meme pendant le suivi)!C_RST!
echo   !C_BLD![3]!C_RST! Exporter ZIP securise          !C_DIM!(anonyme, pour Telegram)!C_RST!
if exist "!PROFILE_FILE!" goto :menu_fr_has_prof
echo   !C_BLD![4]!C_RST! Definir Wilaya / Debit / Offre !C_DIM!(profil optionnel)!C_RST!
goto :menu_fr_tail
:menu_fr_has_prof
echo   !C_BLD![4]!C_RST! Modifier Wilaya / Debit / Offre !C_DIM!(profil optionnel)!C_RST!
:menu_fr_tail
echo   !C_BLD![5]!C_RST! Changer la langue              !C_DIM!(English / Francais)!C_RST!
if "!PEAK_ALERT!"=="1" goto :menu_fr_alert_on
echo   !C_BLD![6]!C_RST! Alerte Sonore Pic !C_DIM![Beta: OFF]  (son debut/fin de pic)!C_RST!
goto :menu_fr_end
:menu_fr_alert_on
echo   !C_BLD![6]!C_RST! Alerte Sonore Pic !C_BLD!!C_GRN![Beta: ON]!C_RST!   !C_DIM!(son debut/fin de pic)!C_RST!
:menu_fr_end
echo   !C_DIM![0] Quitter!C_RST!
if "!UPDATE_VER!"=="" goto :menu_fr_noupd
echo.
echo   !C_BLD!!C_YLW![U] Mise a jour disponible : v!UPDATE_VER!!C_RST!  !C_DIM!(ouvrir telechargement)!C_RST!
:menu_fr_noupd
echo.
echo   !C_YLW!Conseil : Utilisez un cable Ethernet et desactivez VPN / WARP.!C_RST!
echo !C_DIM!========================================================================!C_RST!
set "CHOICE="
set /p "CHOICE=Choix [1-6] (ou ENTREE) : "

:dispatch_choice
if "!CHOICE!"=="" set "CHOICE=1"
if "!CHOICE!"=="1" goto :run_monitor
if "!CHOICE!"=="2" goto :run_report
if "!CHOICE!"=="3" goto :run_export
if "!CHOICE!"=="4" goto :run_setup
if "!CHOICE!"=="5" goto :select_lang
if "!CHOICE!"=="6" goto :peak_alert_menu
if /i "!CHOICE!"=="u" goto :open_update
if "!CHOICE!"=="0" exit /b 0
goto :menu

:open_update
start "" "https://github.com/touhamii/FTTH-DZ-Peak-Monitor/releases/latest"
goto :menu

:check_update_once
if "!UPDATE_CHECKED!"=="1" goto :eof
set "UPDATE_CHECKED=1"
set "UPDATE_VER="
if not exist "%~dp0app\update_check.py" goto :eof
if "!PY_MODE!"=="EMBED" goto :chk_upd_embed
if "!PY_MODE!"=="PY" goto :chk_upd_py
for /f "usebackq tokens=1 delims= " %%V in (`python "%~dp0app\update_check.py" --check 2^>nul`) do set "UPDATE_VER=%%V"
goto :eof
:chk_upd_embed
for /f "usebackq tokens=1 delims= " %%V in (`""%~dp0app\runtime\python.exe" "%~dp0app\update_check.py" --check 2^>nul"`) do set "UPDATE_VER=%%V"
goto :eof
:chk_upd_py
for /f "usebackq tokens=1 delims= " %%V in (`py -3 "%~dp0app\update_check.py" --check 2^>nul`) do set "UPDATE_VER=%%V"
goto :eof

:peak_alert_menu
cls
if /i "!UI_LANG!"=="fr" goto :peak_alert_menu_fr
echo !C_DIM!========================================================================!C_RST!
echo   !C_BLD!!C_CYN!Peak Sound Alert [Beta]!C_RST!  !C_DIM!(Bluetooth & Speakers)!C_RST!
echo !C_DIM!========================================================================!C_RST!
echo.
if "!PEAK_ALERT!"=="1" goto :pa_en_is_on
echo   Status : !C_DIM!OFF (default)!C_RST!
echo.
echo   !C_BLD!!C_GRN![1] Turn ON!C_RST!                !C_DIM!(play chime on peak start/end)!C_RST!
goto :pa_en_rest
:pa_en_is_on
echo   Status : !C_BLD!!C_GRN!ON!C_RST!
echo.
echo   !C_BLD!!C_YLW![1] Turn OFF!C_RST!               !C_DIM!(mute peak alerts)!C_RST!
:pa_en_rest
echo   !C_BLD![2]!C_RST! Test Peak-END Sound    !C_DIM!(clear to play fanfare)!C_RST!
echo   !C_BLD![3]!C_RST! Test Peak-START Sound  !C_DIM!(peak entered alert)!C_RST!
echo   !C_DIM![0] Back to Menu!C_RST!
echo.
echo !C_DIM!========================================================================!C_RST!
set "PA_CH="
set /p "PA_CH=Choice [1-3, 0=Back] : "
goto :peak_alert_dispatch

:peak_alert_menu_fr
echo !C_DIM!========================================================================!C_RST!
echo   !C_BLD!!C_CYN!Alerte Sonore Pic [Beta]!C_RST!  !C_DIM!(Bluetooth et Haut-parleurs)!C_RST!
echo !C_DIM!========================================================================!C_RST!
echo.
if "!PEAK_ALERT!"=="1" goto :pa_fr_is_on
echo   Statut : !C_DIM!OFF (par defaut)!C_RST!
echo.
echo   !C_BLD!!C_GRN![1] Activer (ON)!C_RST!           !C_DIM!(son debut et fin de pic)!C_RST!
goto :pa_fr_rest
:pa_fr_is_on
echo   Statut : !C_BLD!!C_GRN!ON!C_RST!
echo.
echo   !C_BLD!!C_YLW![1] Desactiver (OFF)!C_RST!       !C_DIM!(couper les alertes)!C_RST!
:pa_fr_rest
echo   !C_BLD![2]!C_RST! Tester son FIN DE PIC    !C_DIM!(retour normal)!C_RST!
echo   !C_BLD![3]!C_RST! Tester son DEBUT DE PIC  !C_DIM!(entree en pic)!C_RST!
echo   !C_DIM![0] Retour au menu!C_RST!
echo.
echo !C_DIM!========================================================================!C_RST!
set "PA_CH="
set /p "PA_CH=Choix [1-3, 0=Retour] : "

:peak_alert_dispatch
if "!PA_CH!"=="" goto :menu
if "!PA_CH!"=="0" goto :menu
if "!PA_CH!"=="1" goto :peak_alert_toggle
if "!PA_CH!"=="2" goto :peak_alert_test_end
if "!PA_CH!"=="3" goto :peak_alert_test_start
goto :peak_alert_menu

:peak_alert_toggle
if "!PEAK_ALERT!"=="1" (
    set "PEAK_ALERT=0"
) else (
    set "PEAK_ALERT=1"
)
if exist "%~dp0app" (
    >"!ALERT_FILE!" echo !PEAK_ALERT!
)
goto :peak_alert_menu

:peak_alert_test_end
echo.
call :exec_py "%~dp0app\peak_alert.py" --test-end --lang !UI_LANG!
goto :peak_alert_menu

:peak_alert_test_start
echo.
call :exec_py "%~dp0app\peak_alert.py" --test-start --lang !UI_LANG!
goto :peak_alert_menu

:run_monitor
cls
set "MON_FLAGS=--lang !UI_LANG!"
if "!SKIPPED_SETUP!"=="1" set "MON_FLAGS=!MON_FLAGS! --non-interactive"
if "!PEAK_ALERT!"=="1" set "MON_FLAGS=!MON_FLAGS! --peak-alert"
call :exec_py "%~dp0app\ping_monitor.py" !MON_FLAGS!
set "RC=!errorlevel!"
if "!RC!"=="10" goto :menu
echo.
pause
goto :menu

:run_monitor_args
call :exec_py "%~dp0app\ping_monitor.py" %*
set "RC=!errorlevel!"
echo.
exit /b !RC!

:run_report
cls
call :exec_py "%~dp0app\analyze_logs.py" --open --lang !UI_LANG!
set "RC=!errorlevel!"
echo.
pause
goto :menu

:run_export
cls
call :exec_py "%~dp0app\analyze_logs.py" --export-share --open-folder --lang !UI_LANG!
set "RC=!errorlevel!"
echo.
pause
goto :menu

:run_setup
cls
call :exec_py "%~dp0app\ping_monitor.py" --setup-only --lang !UI_LANG!
set "RC=!errorlevel!"
if "!RC!"=="10" goto :menu
set "SKIPPED_SETUP=0"
echo.
pause
goto :menu

:exec_py
if "!PY_MODE!"=="EMBED" (
    "%~dp0app\runtime\python.exe" %*
    exit /b !errorlevel!
)
if "!PY_MODE!"=="PY" (
    py -3 %*
    exit /b !errorlevel!
)
python %*
exit /b !errorlevel!
