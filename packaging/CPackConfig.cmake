# Installer configuration, included from the top-level CMakeLists.txt.
#   Windows: NSIS installer (.exe) + portable ZIP
#   Linux:   Debian package (.deb) + TGZ
# Build with:  cpack --config <build>/CPackConfig.cmake -C Release

set(CPACK_PACKAGE_NAME "PhylaxBox")
set(CPACK_PACKAGE_VENDOR "PhylaxBox")
set(CPACK_PACKAGE_DESCRIPTION_SUMMARY "${PROJECT_DESCRIPTION}")
set(CPACK_PACKAGE_HOMEPAGE_URL "${PROJECT_HOMEPAGE_URL}")
set(CPACK_PACKAGE_VERSION "${PB_VERSION}")
set(CPACK_PACKAGE_VERSION_MAJOR "${PROJECT_VERSION_MAJOR}")
set(CPACK_PACKAGE_VERSION_MINOR "${PROJECT_VERSION_MINOR}")
set(CPACK_PACKAGE_VERSION_PATCH "${PROJECT_VERSION_PATCH}")
set(CPACK_PACKAGE_INSTALL_DIRECTORY "PhylaxBox")
# Shown by the installers: GPL-3.0-or-later notice and warranty disclaimer
# (the full LICENSE and THIRD_PARTY_NOTICES.md are installed in doc/).
set(CPACK_RESOURCE_FILE_LICENSE "${CMAKE_CURRENT_LIST_DIR}/installer-notice.txt")
set(CPACK_STRIP_FILES ON)
# Monolithic packages: only the desktop app and native host have install
# rules (tests and dependencies install nothing).

if(WIN32)
    set(CPACK_GENERATOR "NSIS;ZIP")
    set(CPACK_PACKAGE_FILE_NAME "PhylaxBox-${PB_VERSION}-windows-x64")
    set(CPACK_PACKAGE_EXECUTABLES "PhylaxBox;PhylaxBox")
    set(CPACK_NSIS_INSTALL_ROOT "$PROGRAMFILES64")
    set(CPACK_NSIS_DISPLAY_NAME "PhylaxBox")
    set(CPACK_NSIS_PACKAGE_NAME "PhylaxBox ${PB_VERSION}")
    set(CPACK_NSIS_INSTALLED_ICON_NAME "bin\\\\PhylaxBox.exe")
    set(CPACK_NSIS_URL_INFO_ABOUT "${PROJECT_HOMEPAGE_URL}")
    set(CPACK_NSIS_ENABLE_UNINSTALL_BEFORE_INSTALL ON)
    set(CPACK_NSIS_MODIFY_PATH OFF)
    set(CPACK_NSIS_EXECUTABLES_DIRECTORY "bin")
    set(CPACK_NSIS_MUI_FINISHPAGE_RUN "PhylaxBox.exe")
    # Browser registration of the native messaging host (spec §9): each
    # browser reads a registry key pointing to the host manifest in bin.
    # CPack copies these commands into CPackConfig.cmake without escaping,
    # so backslashes are halved once more: "\\\\" here is "\" in the script.
    set(PB_NMH "com.phylaxbox.native_host")
    set(PB_NMH_INSTALL "SetRegView 64\n")
    set(PB_NMH_UNINSTALL "SetRegView 64\n")
    foreach(entry "Google\\\\Chrome;chromium" "Microsoft\\\\Edge;chromium" "Chromium;chromium" "Mozilla;firefox")
        list(GET entry 0 vendor)
        list(GET entry 1 flavor)
        set(key "Software\\\\${vendor}\\\\NativeMessagingHosts\\\\${PB_NMH}")
        string(APPEND PB_NMH_INSTALL "WriteRegStr HKLM '${key}' '' '$INSTDIR\\\\bin\\\\${PB_NMH}.${flavor}.json'\n")
        string(APPEND PB_NMH_UNINSTALL "DeleteRegKey HKLM '${key}'\n")
    endforeach()
    string(APPEND PB_NMH_INSTALL "SetRegView lastused")
    string(APPEND PB_NMH_UNINSTALL "SetRegView lastused")
    set(CPACK_NSIS_EXTRA_INSTALL_COMMANDS "${PB_NMH_INSTALL}")
    set(CPACK_NSIS_EXTRA_UNINSTALL_COMMANDS "${PB_NMH_UNINSTALL}")
elseif(UNIX AND NOT APPLE)
    set(CPACK_GENERATOR "DEB;TGZ")
    set(CPACK_PACKAGE_FILE_NAME "phylaxbox-${PB_VERSION}-linux-x86_64")
    set(CPACK_PACKAGING_INSTALL_PREFIX "/usr")

    # Debian versions: "-" separates the package revision, "~" sorts before
    # the release, so 1.2.0-beta.1 becomes 1.2.0~beta.1.
    string(REPLACE "-" "~" PB_DEB_VERSION "${PB_VERSION}")
    set(CPACK_DEBIAN_PACKAGE_NAME "phylaxbox")
    set(CPACK_DEBIAN_PACKAGE_VERSION "${PB_DEB_VERSION}")
    # The file name keeps the tag's spelling: GitHub release assets turn "~"
    # into ".", which would break SHA256SUMS. The package Version stays "~".
    set(CPACK_DEBIAN_FILE_NAME "phylaxbox_${PB_VERSION}_amd64.deb")
    set(CPACK_DEBIAN_PACKAGE_ARCHITECTURE "amd64")
    set(CPACK_DEBIAN_PACKAGE_SECTION "utils")
    set(CPACK_DEBIAN_PACKAGE_MAINTAINER "PhylaxBox developers")
    # Runtime libraries (GTK, WebKitGTK...) computed from the binary.
    set(CPACK_DEBIAN_PACKAGE_SHLIBDEPS ON)
    # CA certificates are read from /etc/ssl/certs for HTTPS.
    set(CPACK_DEBIAN_PACKAGE_DEPENDS "ca-certificates")
    # Link the native messaging host manifest into the Chromium browsers'
    # system directories on install, remove the links on removal.
    set(CPACK_DEBIAN_PACKAGE_CONTROL_EXTRA
        "${CMAKE_CURRENT_LIST_DIR}/linux/postinst;${CMAKE_CURRENT_LIST_DIR}/linux/prerm")
    set(CPACK_DEBIAN_PACKAGE_CONTROL_STRICT_PERMISSION ON)
endif()

include(CPack)
