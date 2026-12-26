#
# lldp_CHECK_LANDLOCK
#

AC_DEFUN([lldp_CHECK_LANDLOCK], [
   AS_IF([test x"$enable_landlock" != x"no" -a x"$enable_privsep" = x"yes"], [
      AC_CHECK_DECL([SYS_landlock_create_ruleset], [
         AC_DEFINE([USE_LANDLOCK], 1, [Define to indicate to enable Landlock support])
         with_landlock=yes
      ], [
         if test x"$enable_landlock" = x"yes"; then
            AC_MSG_FAILURE([*** no Landlock support found])
         fi
         with_landlock=no
      ], [[#include <sys/syscall.h>]])
   ], [
      with_landlock=no
   ])
])
