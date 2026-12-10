cmake_minimum_required(VERSION 3.16)
project(sshmanager VERSION 1.2.1 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_AUTOMOC ON)

find_package(Qt6 6.2 REQUIRED COMPONENTS Core Gui Widgets Network Svg LinguistTools)
find_package(OpenSSL REQUIRED)
find_package(qtermwidget6 REQUIRED)

add_executable(sshmanager
  src/main.cpp
  src/paths.cpp
  src/paths.h
  src/crypto.cpp
  src/crypto.h
  src/model.cpp
  src/model.h
  src/vault.cpp
  src/vault.h
  src/vaultbackup.cpp
  src/vaultbackup.h
  src/masterdialog.cpp
  src/masterdialog.h
  src/sshcommand.cpp
  src/sshcommand.h
  src/askpass.cpp
  src/askpass.h
  src/totp.cpp
  src/totp.h
  src/sessionview.cpp
  src/sessionview.h
  src/detachedwindow.cpp
  src/detachedwindow.h
  src/splithost.cpp
  src/splithost.h
  src/sessionlog.cpp
  src/sessionlog.h
  src/connectiondialog.cpp
  src/connectiondialog.h
  src/terminaldialog.cpp
  src/terminaldialog.h
  src/commandpalette.cpp
  src/commandpalette.h
  src/sftpclient.cpp
  src/sftpclient.h
  src/filetransferdialog.cpp
  src/filetransferdialog.h
  src/mainwindow.cpp
  src/mainwindow.h
  src/tunnelprobe.cpp
  src/tunnelprobe.h
  src/tunnelservice.cpp
  src/tunnelservice.h
  src/knownhosts.cpp
  src/knownhosts.h
  src/knownhostsdialog.cpp
  src/knownhostsdialog.h
  src/snippets.cpp
  src/snippets.h
  src/snippetdialog.cpp
  src/snippetdialog.h
  src/icons.cpp
  src/icons.h
  src/openssh.cpp
  src/openssh.h
  src/foreignimport.cpp
  src/foreignimport.h
  src/localshells.cpp
  src/localshells.h
  src/archivetransfer.cpp
  src/archivetransfer.h
  src/externaltools.cpp
  src/externaltools.h
  src/sessionend.cpp
  src/sessionend.h
  src/sessionrestore.cpp
  src/sessionrestore.h
  src/hostprobe.cpp
  src/hostprobe.h
  src/remoterun.cpp
  src/remoterun.h
  src/batchdialog.cpp
  src/batchdialog.h
  src/hosthealth.cpp
  src/hosthealth.h
  src/monitor.cpp
  src/monitor.h
  src/highlight.cpp
  src/highlight.h
  src/credaudit.cpp
  src/credaudit.h
  src/titlerow.cpp
  src/titlerow.h
  src/settingsdialog.cpp
  src/settingsdialog.h
  src/apptheme.cpp
  src/apptheme.h
)

if(APPLE)
  # Ribbon tabs beside the traffic lights (title bar shared with the content).
  target_sources(sshmanager PRIVATE src/macwindowchrome.cpp src/macwindowchrome.h)
endif()

if(UNIX AND NOT APPLE)
  # Experimental: frameless window, ribbon tab row as the title bar.
  target_sources(sshmanager PRIVATE src/linuxwindowchrome.cpp src/linuxwindowchrome.h)
endif()

target_include_directories(sshmanager PRIVATE src)
# Shown in Help › About (QCoreApplication::applicationVersion()).
target_compile_definitions(sshmanager PRIVATE SSHMANAGER_VERSION="${PROJECT_VERSION}")
target_link_libraries(sshmanager PRIVATE
  Qt6::Core Qt6::Gui Qt6::Widgets Qt6::Network Qt6::Svg
  qtermwidget6
  OpenSSL::Crypto
)

# Some features need the qtermwidget API added by patches/qtermwidget.
# Distribution packages lack it: build without those parts instead of failing.
set(_qtw_header_text "")
get_target_property(_qtw_includes qtermwidget6 INTERFACE_INCLUDE_DIRECTORIES)
foreach(_dir IN LISTS _qtw_includes)
  foreach(_header "${_dir}/qtermwidget.h" "${_dir}/qtermwidget6/qtermwidget.h")
    if(EXISTS "${_header}")
      file(READ "${_header}" _qtw_text)
      string(APPEND _qtw_header_text "${_qtw_text}")
    endif()
  endforeach()
endforeach()

# 0002: automatic command history.
string(FIND "${_qtw_header_text}" "cursorLineText" _qtw_found)
if(NOT _qtw_found EQUAL -1)
  target_compile_definitions(sshmanager PRIVATE SSHMANAGER_QTW_CURSOR_LINE=1)
  message(STATUS "qtermwidget: cursorLineText() available, command history enabled")
else()
  message(STATUS "qtermwidget: no cursorLineText(), typed commands are not recorded "
                 "(see patches/qtermwidget)")
endif()

# 0003: exit code in the end-of-session report.
string(FIND "${_qtw_header_text}" "setExitDialogEnabled" _qtw_found)
if(NOT _qtw_found EQUAL -1)
  target_compile_definitions(sshmanager PRIVATE SSHMANAGER_QTW_EXIT_INFO=1)
  message(STATUS "qtermwidget: exit code available")
else()
  message(STATUS "qtermwidget: no exit code, session end reasons come from the output only "
                 "(see patches/qtermwidget)")
endif()

# 0004: remote working directory reported with OSC 7.
string(FIND "${_qtw_header_text}" "reportedWorkingUrl" _qtw_found)
if(NOT _qtw_found EQUAL -1)
  target_compile_definitions(sshmanager PRIVATE SSHMANAGER_QTW_WORKING_URL=1)
  message(STATUS "qtermwidget: reportedWorkingUrl() available, the Files panel can follow the terminal")
else()
  message(STATUS "qtermwidget: no reportedWorkingUrl(), the Files panel does not follow the "
                 "terminal folder (see patches/qtermwidget)")
endif()

# 0005: keyword highlighting.
string(FIND "${_qtw_header_text}" "setHighlightRules" _qtw_found)
if(NOT _qtw_found EQUAL -1)
  target_compile_definitions(sshmanager PRIVATE SSHMANAGER_QTW_HIGHLIGHT=1)
  message(STATUS "qtermwidget: setHighlightRules() available, keyword highlighting enabled")
else()
  message(STATUS "qtermwidget: no setHighlightRules(), no keyword highlighting "
                 "(see patches/qtermwidget)")
endif()

# Compile the translator catalogs and embed them under :/i18n.
qt_add_lrelease(
  TS_FILES
    translations/sshmanager_it.ts
    translations/sshmanager_en.ts
  QM_FILES_OUTPUT_VARIABLE sshmanager_qm_files
)
foreach(qm_file IN LISTS sshmanager_qm_files)
  get_filename_component(qm_name "${qm_file}" NAME)
  set_source_files_properties("${qm_file}" PROPERTIES QT_RESOURCE_ALIAS "${qm_name}")
endforeach()
qt_add_resources(sshmanager "translations"
  PREFIX "/i18n"
  FILES ${sshmanager_qm_files}
)

install(TARGETS sshmanager RUNTIME DESTINATION bin)

# Automated tests (ctest), built when Qt Test is available.
find_package(Qt6 6.2 QUIET COMPONENTS Test)
option(SSHMANAGER_BUILD_TESTS "Build the automated tests" ${Qt6Test_FOUND})
if(SSHMANAGER_BUILD_TESTS)
  enable_testing()
  add_executable(test_core
    tests/test_core.cpp
    src/askpass.cpp
    src/totp.cpp
    src/sessionlog.cpp
    src/foreignimport.cpp
    src/localshells.cpp
    src/sshcommand.cpp
    src/snippets.cpp
    src/vault.cpp
    src/vaultbackup.cpp
    src/sessionend.cpp
    src/sessionrestore.cpp
    src/monitor.cpp
    src/highlight.cpp
    src/credaudit.cpp
    src/model.cpp
    src/crypto.cpp
    src/paths.cpp
  )
  target_include_directories(test_core PRIVATE src)
  target_link_libraries(test_core PRIVATE Qt6::Widgets Qt6::Test OpenSSL::Crypto)
  # The askpass integration tests run the real executable.
  target_compile_definitions(test_core PRIVATE SSHMANAGER_EXE="$<TARGET_FILE:sshmanager>")
  add_dependencies(test_core sshmanager)
  add_test(NAME core COMMAND test_core)
  # Session logging through a real SessionView and terminal.
  add_executable(test_session
    tests/test_session.cpp
    src/detachedwindow.cpp
    src/splithost.cpp
    src/commandpalette.cpp
    src/filetransferdialog.cpp
    src/sftpclient.cpp
    src/apptheme.cpp
    src/localshells.cpp
    src/sessionview.cpp
    src/monitor.cpp
    src/highlight.cpp
    src/credaudit.cpp
    src/titlerow.cpp
    src/settingsdialog.cpp
    src/macwindowchrome.cpp
    src/macwindowchrome.h
    src/sessionend.cpp
    src/sessionlog.cpp
    src/snippets.cpp
    src/knownhosts.cpp
    src/sshcommand.cpp
    src/model.cpp
    src/crypto.cpp
    src/paths.cpp
  )
  target_include_directories(test_session PRIVATE src)
  target_link_libraries(test_session PRIVATE
    Qt6::Widgets Qt6::Svg Qt6::Test qtermwidget6 OpenSSL::Crypto)
  # Same optional qtermwidget features as the application.
  target_compile_definitions(test_session PRIVATE
    $<TARGET_PROPERTY:sshmanager,COMPILE_DEFINITIONS>
    SSHMANAGER_EXE="$<TARGET_FILE:sshmanager>")
  add_dependencies(test_session sshmanager)
  # qtermwidget links as a GUI library on Windows: use Qt's WinMain entry point.
  # Results go to a file with "-o session.txt,txt" (no console).
  set_target_properties(test_session PROPERTIES WIN32_EXECUTABLE ON)
  add_test(NAME session COMMAND test_session)

  if(WIN32)
    target_sources(test_session PRIVATE src/windowchrome.cpp src/windowchrome.h)
    # Qt and OpenSSL DLLs are next to sshmanager.exe (windeployqt).
    set_tests_properties(core session PROPERTIES WORKING_DIRECTORY $<TARGET_FILE_DIR:sshmanager>)
  endif()
endif()

if(WIN32)
  # GUI subsystem: no console window. The askpass mode still works, OpenSSH
  # hands its pipes to the helper through the standard handles.
  set_target_properties(sshmanager PROPERTIES WIN32_EXECUTABLE ON)

  # Executable icon and version information (Explorer, taskbar, Properties).
  enable_language(RC)
  configure_file(resources/sshmanager.rc.in "${CMAKE_CURRENT_BINARY_DIR}/sshmanager.rc" @ONLY)
  target_sources(sshmanager PRIVATE "${CMAKE_CURRENT_BINARY_DIR}/sshmanager.rc")

  # GetExtendedTcpTable, for the tunnel listening state.
  target_link_libraries(sshmanager PRIVATE iphlpapi ws2_32)

  # Title bar integrated into the ribbon (native caption removed).
  target_sources(sshmanager PRIVATE src/windowchrome.cpp src/windowchrome.h)

  # Runtime files next to the executable, so the build directory can be run
  # directly (Qt itself is added with windeployqt, see README):
  #  - libqtermwidget6.dll and its keyboard layouts / color schemes
  #  - the OpenSSL libcrypto DLL
  get_filename_component(_qtw_prefix "${qtermwidget6_DIR}/../../.." ABSOLUTE)
  set(_qtw_data "${_qtw_prefix}/share/qtermwidget6")

  get_filename_component(_ossl_root "${OPENSSL_INCLUDE_DIR}/.." ABSOLUTE)
  file(GLOB _ossl_dlls "${_ossl_root}/bin/libcrypto-*.dll")

  add_custom_command(TARGET sshmanager POST_BUILD
    COMMAND ${CMAKE_COMMAND} -E copy_if_different
            $<TARGET_FILE:qtermwidget6> ${_ossl_dlls} $<TARGET_FILE_DIR:sshmanager>
    COMMAND ${CMAKE_COMMAND} -E copy_directory
            "${_qtw_data}/kb-layouts" "$<TARGET_FILE_DIR:sshmanager>/kb-layouts"
    COMMAND ${CMAKE_COMMAND} -E copy_directory
            "${_qtw_data}/color-schemes" "$<TARGET_FILE_DIR:sshmanager>/color-schemes"
    VERBATIM)

  install(FILES $<TARGET_FILE:qtermwidget6> ${_ossl_dlls} DESTINATION bin)
  install(DIRECTORY "${_qtw_data}/kb-layouts" "${_qtw_data}/color-schemes" DESTINATION bin)
endif()
