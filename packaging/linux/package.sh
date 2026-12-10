#!/usr/bin/env bash
# Builds SSH Manager in Release and packages it for Linux.
#
#   1. configures and builds a Release build against the patched QTermWidget
#      in the deps prefix (default: ~/.local/sshm-deps, see README);
#   2. installs it into a staging folder and adds libqtermwidget6,
#      kb-layouts, color-schemes and the licence files;
#   3. checks that every shared library resolves and that the application
#      starts (offscreen probe, same marker as packaging/windows/package.ps1);
#   4. writes dist/SSHManager-<version>-linux-<arch>.tar.gz
#      (portable: extract and run ./sshmanager.sh).
#
# Qt 6 (qt6-base, qt6-svg) and OpenSSL are NOT bundled: they come from the
# target distribution, like the OpenSSH client used by the optional
# "OpenSSH client" feature.
#
# Usage: packaging/linux/package.sh [--prefix DIR] [--build-dir DIR] [--out-dir DIR]

set -euo pipefail

source_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
root="$(dirname "$source_dir")"
prefix="$HOME/.local/sshm-deps"
build_dir="$root/build-release"
out_dir="$root/dist"

while [[ $# -gt 0 ]]; do
    case "$1" in
        --prefix)    prefix="$2";    shift 2 ;;
        --build-dir) build_dir="$2"; shift 2 ;;
        --out-dir)   out_dir="$2";   shift 2 ;;
        *) echo "Unknown option: $1" >&2; exit 1 ;;
    esac
done

for tool in cmake g++ ldd tar timeout; do
    command -v "$tool" >/dev/null || { echo "Missing tool: $tool" >&2; exit 1; }
done

# The deps prefix must hold the patched QTermWidget (README, "QTermWidget
# from source"): the distribution package lacks the APIs SSH Manager uses.
qtw_libdir=""
for d in "$prefix/lib" "$prefix/lib64"; do
    [[ -d "$d/cmake/qtermwidget6" ]] && qtw_libdir="$d" && break
done
if [[ -z "$qtw_libdir" ]]; then
    echo "Missing patched qtermwidget6 in $prefix (see README, Linux section)." >&2
    exit 1
fi
qtw_data="$prefix/share/qtermwidget6"
[[ -d "$qtw_data/kb-layouts" && -d "$qtw_data/color-schemes" ]] || {
    echo "Missing kb-layouts/color-schemes under $qtw_data" >&2; exit 1; }

# Version from project(... VERSION x.y.z) in CMakeLists.txt.
version="$(sed -n 's/^project(sshmanager VERSION \([0-9.]*\).*/\1/p' "$source_dir/CMakeLists.txt")"
[[ -n "$version" ]] || { echo 'Version not found in CMakeLists.txt' >&2; exit 1; }
echo "== SSH Manager $version"

# 1. Release build.
echo '== Build'
cmake -S "$source_dir" -B "$build_dir" -DCMAKE_BUILD_TYPE=Release \
      -DCMAKE_PREFIX_PATH="$prefix"
cmake --build "$build_dir" -j"$(nproc)"

# 2. Staging folder: install rules, then the QTermWidget runtime.
echo '== Staging'
install_root="$build_dir/package-root"
rm -rf "$install_root"
cmake --install "$build_dir" --prefix "$install_root" --strip
stage="$install_root/bin"

cp -a "$qtw_libdir"/libqtermwidget6.so* "$stage/"
cp -a "$qtw_data/kb-layouts" "$qtw_data/color-schemes" "$stage/"

# Launcher: the bundled library is found without installing anything.
cat > "$stage/sshmanager.sh" <<'EOF'
#!/usr/bin/env bash
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
export LD_LIBRARY_PATH="$here${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
exec "$here/sshmanager" "$@"
EOF
chmod +x "$stage/sshmanager.sh"

# Licences: the project, QTermWidget, and a note on the other components.
mkdir -p "$stage/licenses"
cp "$source_dir/LICENSE" "$stage/LICENSE.txt"
qtw_source="$root/qtermwidget"
for name in LICENSE LICENSE.BSD-3-clause LICENSE.LGPL2+; do
    [[ -f "$qtw_source/$name" ]] && cp "$qtw_source/$name" "$stage/licenses/qtermwidget-$name.txt"
done
cat > "$stage/licenses/THIRD-PARTY.txt" <<EOF
SSH Manager $version - componenti di terze parti / third-party components

- Qt 6 (LGPL v3): https://www.qt.io/licensing/
  Non incluso: usa le librerie Qt 6 della distribuzione (qt6-base, qt6-svg).
- QTermWidget (GPL v2 o successiva, con parti BSD-3-Clause e LGPL 2+), con le
  modifiche in patches/qtermwidget del codice sorgente: vedi qtermwidget-*.txt.
  La libreria è inclusa (libqtermwidget6.so*) e può essere sostituita.
- OpenSSL (Apache License 2.0): https://www.openssl.org/source/license.html
  Non incluso: usa libcrypto della distribuzione.

Il client OpenSSH non e' incluso: viene usato quello della distribuzione
(ssh, funzionalita' facoltativa "Client OpenSSH").
EOF

# 3. Checks: every shared library resolves, the bundled QTermWidget is the
#    one actually loaded, and the application starts (offscreen, so nothing
#    appears on screen; the probe writes its marker file and quits).
echo '== Checks'
for binary in "$stage/sshmanager" "$stage"/libqtermwidget6.so.*.*; do
    missing="$(LD_LIBRARY_PATH="$stage" ldd "$binary" | grep 'not found' || true)"
    [[ -z "$missing" ]] || { echo "Missing libraries for $(basename "$binary"):" >&2
                            echo "$missing" >&2; exit 1; }
done
LD_LIBRARY_PATH="$stage" ldd "$stage/sshmanager" | grep -q "libqtermwidget6.so.2 => $stage/" || {
    echo 'sshmanager does not load the bundled libqtermwidget6' >&2; exit 1; }

marker="$(mktemp)"
rm -f "$marker"
QT_QPA_PLATFORM=offscreen SSHMANAGER_STARTUP_PROBE="$marker" \
    LD_LIBRARY_PATH="$stage" timeout 20 "$stage/sshmanager" || true
[[ -f "$marker" ]] || { echo 'sshmanager did not start correctly from the package folder' >&2; exit 1; }
sed 's/^/  /' "$marker"
rm -f "$marker"
echo 'Libraries complete, startup OK'

# 4. Portable tar.gz, with a top-level "SSH Manager" folder.
echo '== Tarball'
mkdir -p "$out_dir"
app_folder="$install_root/SSH Manager"
rm -rf "$app_folder"
mv "$stage" "$app_folder"
tarball="$out_dir/SSHManager-$version-linux-$(uname -m).tar.gz"
rm -f "$tarball"
tar -czf "$tarball" -C "$install_root" 'SSH Manager'
echo "$tarball"
echo 'Done.'
