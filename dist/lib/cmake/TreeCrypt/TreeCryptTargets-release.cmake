#----------------------------------------------------------------
# Generated CMake target import file for configuration "Release".
#----------------------------------------------------------------

# Commands may need to know the format version.
set(CMAKE_IMPORT_FILE_VERSION 1)

# Import target "TreeCrypt::treecrypt" for configuration "Release"
set_property(TARGET TreeCrypt::treecrypt APPEND PROPERTY IMPORTED_CONFIGURATIONS RELEASE)
set_target_properties(TreeCrypt::treecrypt PROPERTIES
  IMPORTED_LOCATION_RELEASE "${_IMPORT_PREFIX}/bin/treecrypt"
  )

list(APPEND _cmake_import_check_targets TreeCrypt::treecrypt )
list(APPEND _cmake_import_check_files_for_TreeCrypt::treecrypt "${_IMPORT_PREFIX}/bin/treecrypt" )

# Import target "TreeCrypt::core" for configuration "Release"
set_property(TARGET TreeCrypt::core APPEND PROPERTY IMPORTED_CONFIGURATIONS RELEASE)
set_target_properties(TreeCrypt::core PROPERTIES
  IMPORTED_LINK_INTERFACE_LANGUAGES_RELEASE "CXX"
  IMPORTED_LOCATION_RELEASE "${_IMPORT_PREFIX}/lib/libtreecrypt_core.a"
  )

list(APPEND _cmake_import_check_targets TreeCrypt::core )
list(APPEND _cmake_import_check_files_for_TreeCrypt::core "${_IMPORT_PREFIX}/lib/libtreecrypt_core.a" )

# Commands beyond this point should not need to know the version.
set(CMAKE_IMPORT_FILE_VERSION)
