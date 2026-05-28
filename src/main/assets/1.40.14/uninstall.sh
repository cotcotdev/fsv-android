#!/bin/bash

echo ======================================================
echo de-installation des fournitures sante-social 1.40.1405
echo ======================================================


pkgutil --unlink fr.sesamvitale.fsv-1.40.1405.pkg >/dev/null 2>&1
pkgutil --forget fr.sesamvitale.fsv-1.40.1405.pkg >/dev/null 2>&1

rm -fr /Library/application\ Support/santesocial/fsv/1.40.14 >/dev/null 2>&1
rm -fr /Library/Logs/santesocial/fsv/1.40.14 >/dev/null 2>&1
rm -fr /Library/Preferences/santesocial/fsv/1.40.14 >/dev/null 2>&1


