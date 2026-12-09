#!/bin/sh
# The corresponding source of a swirlgate installer ISO: one tar of Debian's source packages, at the exact
# versions of every package on the medium, with a manifest. The medium redistributes Debian's packages (GPL,
# LGPL and others) and non-free firmware, so the source goes out with it. Run it on the ISO that is to be published, in the same run as build-iso.sh. Runs on any
# Debian-ish host (arm64 is fine). Needs: xorriso dpkg-deb apt-get apt-cache curl jq cpio gzip tar sha256sum.
# It uses its own apt configuration (sources, lists and cache under $SWIRLGATE_SRC_APT, default
# ~/.cache/swirlgate-source-archive/apt); the host's /etc/apt is not touched and nothing is installed.
#
#   installer/source-archive.sh <swirlgate-installer-X-amd64.iso> <outdir>
#   → <outdir>/swirlgate-installer-<X>-sources.tar   (+ .sha256, a bare file name like the ISO's)
#
# What goes in: (1) every .deb and .udeb in /pool and /firmware on the medium, (2) the udebs the installer's
# initrd is assembled from (read from its dpkg status) and the debian-installer build itself, (3) what the
# packages declare in Built-Using (code linked in from another source package: GRUB carries lzo2, the signed
# kernel, GRUB and shim come from their unsigned source packages), (4) the sources Debian's README.source on
# the medium names (syslinux, for isolinux). Binary version → source version: the Source: field's "(version)"
# when there is one, else the binary version without a binNMU "+bN". Each source is fetched with
# apt-get source at that exact version; a version the mirrors no longer carry comes from snapshot.debian.org,
# and each such case is written to FALLBACKS.txt. Every file is checked against the .dsc's sha256 list; the
# .dsc itself was checked by apt against the signed Sources index, or (snapshot) only by those checksums.
# Packages from non-free, non-free-firmware and contrib are listed in NONFREE.tsv with their copyright file.
# This is the medium only: what the installer downloads from deb.debian.org during the install is not on it,
# and comes straight from Debian to the box.
set -eu
LC_ALL=C; export LC_ALL
[ $# -eq 2 ] || { echo "usage: $0 <swirlgate-installer-X-amd64.iso> <outdir>" >&2; exit 2; }
iso=$(readlink -f "$1")
mkdir -p "$2"
out=$(cd "$2" && pwd)
[ -f "$iso" ] || { echo "no such ISO: $1" >&2; exit 1; }
for t in xorriso dpkg-deb apt-get apt-cache curl jq cpio gzip tar sha256sum; do
    command -v "$t" >/dev/null || { echo "needs $t" >&2; exit 1; }
done

# The ISO is checked against its own .sha256 when it sits next to it (build-iso.sh writes one).
if [ -f "$iso.sha256" ]; then
    (cd "$(dirname "$iso")" && sha256sum -c --quiet "$(basename "$iso").sha256") ||
        { echo "$iso does not match its .sha256" >&2; exit 1; }
fi

APT=${SWIRLGATE_SRC_APT:-${XDG_CACHE_HOME:-$HOME/.cache}/swirlgate-source-archive/apt}
KEYRING=${DEBIAN_KEYRING:-/usr/share/keyrings/debian-archive-keyring.pgp}
[ -f "$KEYRING" ] || { echo "no $KEYRING (apt install debian-archive-keyring)" >&2; exit 1; }
SUITE=${DEBIAN_SUITE:-trixie}
COMPONENTS="main contrib non-free non-free-firmware"
work=$out/.sources-work
rm -rf "$work/iso" "$work/tmp"
mkdir -p "$work/iso" "$work/dl" "$work/tmp" "$APT/lists/partial" "$APT/cache/archives/partial"

# 1. The apt configuration of our own: deb-src for the three suites, and amd64 udeb indexes (to find the source
# of an initrd udeb the medium's pool does not carry). Debian's keyring signs the lists.
cat > "$APT/sources.list" <<EOF
deb-src [signed-by=$KEYRING] http://deb.debian.org/debian $SUITE $COMPONENTS
deb-src [signed-by=$KEYRING] http://deb.debian.org/debian $SUITE-updates $COMPONENTS
deb-src [signed-by=$KEYRING] http://deb.debian.org/debian-security $SUITE-security $COMPONENTS
deb [arch=amd64 signed-by=$KEYRING] http://deb.debian.org/debian $SUITE main/debian-installer
EOF
aptopt() {
    apt-get -o Dir::Etc::sourcelist="$APT/sources.list" -o Dir::Etc::sourceparts=/dev/null \
        -o Dir::State::lists="$APT/lists" -o Dir::Cache="$APT/cache" -o Dir::State::status=/dev/null \
        -o APT::Architecture=amd64 -o APT::Architectures=amd64 -o Acquire::Languages=none "$@"
}
aptcache() {
    apt-cache -o Dir::Etc::sourcelist="$APT/sources.list" -o Dir::Etc::sourceparts=/dev/null \
        -o Dir::State::lists="$APT/lists" -o Dir::Cache="$APT/cache" -o Dir::State::status=/dev/null \
        -o APT::Architecture=amd64 -o APT::Architectures=amd64 "$@"
}
echo "apt-get update (private configuration in $APT)"
aptopt -q update >/dev/null

# 2. What is on the medium: the pool, the firmware directory, the installer's initrd, README.source.
echo "reading the medium"
xorriso -osirrox on -indev "$iso" -extract /pool "$work/iso/pool" -extract /firmware "$work/iso/firmware" \
    -extract /install.amd/initrd.gz "$work/iso/initrd.gz" -extract /README.source "$work/iso/README.source" \
    -extract /swirlgate "$work/iso/swirlgate" >/dev/null 2>&1
chmod -R u+rwX "$work/iso"
version=$(dpkg-deb -f "$(ls "$work"/iso/swirlgate/swirlgate_*_all.deb | head -n1)" Version)
name=swirlgate-installer-$version-sources
echo "ISO of swirlgate $version"

# bins.tsv: package, version, arch, kind, medium path, component, source, source version, Built-Using, section.
# pool/ first, then firmware/ for what the pool does not hold. The component is the pool directory, or the
# Section prefix for a package that is only in firmware/.
: > "$work/tmp/bins.tsv"
for f in $(cd "$work/iso" && find pool firmware -type f \( -name '*.deb' -o -name '*.udeb' \) | sort -t/ -k1,1r -k2); do
    c=$(dpkg-deb -f "$work/iso/$f" Package Version Architecture Source Section Built-Using)
    fld() { printf '%s\n' "$c" | sed -n "s/^$1: //p" | head -n1; }
    pkg=$(fld Package); ver=$(fld Version); arch=$(fld Architecture); src=$(fld Source); sec=$(fld Section)
    bu=$(fld Built-Using | sed 's/ (= \([^)]*\))/ \1/g; s/, /,/g')
    awk -F'\t' -v p="$pkg" -v v="$ver" -v a="$arch" '$1==p && $2==v && $3==a {f=1} END{exit !f}' "$work/tmp/bins.tsv" && continue
    case $f in *.udeb) kind=udeb ;; *) kind=deb ;; esac
    case $f in
        pool/*) comp=$(echo "$f" | cut -d/ -f2) ;;
        *) case $sec in */*) comp=${sec%%/*} ;; *) comp=main ;; esac ;;
    esac
    case $src in
        '') sname=$pkg; sver=$ver ;;
        *' ('*) sname=${src%% (*}; sver=${src#*\(}; sver=${sver%\)} ;;
        *) sname=$src; sver=$ver ;;
    esac
    # No explicit source version: the binary's, without a binNMU suffix.
    case $src in *' ('*) ;; *) sver=$(echo "$sver" | sed 's/+b[0-9][0-9]*$//') ;; esac
    printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$pkg" "$ver" "$arch" "$kind" "$f" "$comp" "$sname" "$sver" "${bu:--}" "${sec:--}" >> "$work/tmp/bins.tsv"
done
n_pool=$(wc -l < "$work/tmp/bins.tsv")

# The initrd's own udebs (its dpkg status), those not already in the pool. Source name: from a pool package of
# that name, else from Debian's udeb index, else the package name; the version is the binary's without "+bN".
# The installer build itself is the "debian-installer" pseudo-package, version cdrom-isolinux-<build>.
(cd "$work/tmp" && gzip -dc "$work/iso/initrd.gz" | cpio -id --quiet var/lib/dpkg/status etc/lsb-release 2>/dev/null) || true
[ -f "$work/tmp/var/lib/dpkg/status" ] || { echo "no dpkg status in the initrd" >&2; exit 1; }
awk '/^Package:/{p=$2} /^Version:/{print p "\t" $2}' "$work/tmp/var/lib/dpkg/status" |
while IFS='	' read -r pkg ver; do
    if [ "$pkg" = debian-installer ]; then
        printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$pkg" "$ver" amd64 initrd "(initrd)" main debian-installer "${ver#cdrom-isolinux-}" - - >> "$work/tmp/bins.tsv"
        continue
    fi
    awk -F'\t' -v p="$pkg" -v v="$ver" '$1==p && $2==v {f=1} END{exit !f}' "$work/tmp/bins.tsv" && continue
    # The index says Source: and Built-Using: for that exact version while Debian still carries it; else for the
    # newest one (the source name does not change between versions, the version is then derived).
    c=$(aptcache show "$pkg=$ver" 2>/dev/null || aptcache show "$pkg" 2>/dev/null || true)
    src=$(printf '%s\n' "$c" | sed -n 's/^Source: //p' | head -n1)
    bu=$(printf '%s\n' "$c" | sed -n 's/^Built-Using: //p' | head -n1 | sed 's/ (= \([^)]*\))/ \1/g; s/, /,/g')
    case $src in
        '') sname=$(awk -F'\t' -v p="$pkg" '$1==p {print $7; exit}' "$work/tmp/bins.tsv"); sname=${sname:-$pkg}
            sver=$(echo "$ver" | sed 's/+b[0-9][0-9]*$//') ;;
        *' ('*) sname=${src%% (*}; sver=${src#*\(}; sver=${sver%\)} ;;
        *) sname=$src; sver=$(echo "$ver" | sed 's/+b[0-9][0-9]*$//') ;;
    esac
    printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$pkg" "$ver" amd64 initrd "(initrd)" main "$sname" "$sver" "${bu:--}" - >> "$work/tmp/bins.tsv"
done
n_all=$(wc -l < "$work/tmp/bins.tsv")
echo "$n_pool binary packages in pool/ and firmware/, $((n_all - n_pool)) more only in the initrd"

# README.source names files, which carry no epoch: take it from the index (or snapshot) when the source has one.
with_epoch() {   # name version
    case $2 in *:*) echo "$2"; return ;; esac
    q=$(echo "$2" | sed 's/[].[*^$+]/\\&/g')
    e=$(aptcache showsrc "$1" 2>/dev/null | sed -n 's/^Version: //p' | grep -E "^[0-9]+:$q\$" | head -n1 || true)
    [ -n "$e" ] || e=$(curl -fsSL -A "swirlgate-source-archive" "https://snapshot.debian.org/mr/package/$1/" 2>/dev/null |
        jq -r '.result[].version' 2>/dev/null | grep -E "^[0-9]+:$q\$" | head -n1 || true)
    echo "${e:-$2}"
}
: > "$work/tmp/readme-src.tsv"
sed -n 's/^\([^_ ]*\)_\(.*\)\.dsc$/\1 \2/p' "$work/iso/README.source" | while read -r n v; do
    printf '%s\t%s\tREADME.source\n' "$n" "$(with_epoch "$n" "$v")" >> "$work/tmp/readme-src.tsv"
done

# srcs.tsv: source, version, why. Source: of every binary, the Built-Using entries, README.source's .dsc lines.
{
    awk -F'\t' '{print $7 "\t" $8 "\tbinary"}' "$work/tmp/bins.tsv"
    awk -F'\t' '$9 != "-" {n=split($9, a, ","); for (i=1;i<=n;i++) {split(a[i], b, " "); print b[1] "\t" b[2] "\tbuilt-using"}}' "$work/tmp/bins.tsv"
    cat "$work/tmp/readme-src.tsv"
} | sort -u | awk -F'\t' '{k=$1 "\t" $2; if (k in w) w[k]=w[k] "," $3; else {w[k]=$3; o[++n]=k}} END{for (i=1;i<=n;i++) print o[i] "\t" w[o[i]]}' |
    sort > "$work/tmp/srcs.tsv"
echo "$(wc -l < "$work/tmp/srcs.tsv") source packages (name, version) to fetch"

# 3. Fetch. apt-get source at the exact version; snapshot.debian.org when the mirrors have moved on.
# check_dsc: the .dsc's Checksums-Sha256 against the files next to it.
check_dsc() {
    ( cd "$1" && [ -f "$2" ] &&
      awk '/^Checksums-Sha256:/{f=1; next} /^[^ ]/{f=0} f && NF==3 {print $1 "  " $3}' "$2" > .sums &&
      [ -s .sums ] && sha256sum -c --quiet .sums >/dev/null 2>&1 &&
      awk '/^Checksums-Sha256:/{f=1; next} /^[^ ]/{f=0} f && NF==3 {print $2 " " $3}' "$2" |
          while read -r size file; do [ "$(wc -c < "$file")" -eq "$size" ] || exit 1; done )
}
snapshot_fetch() {   # name version dir
    api=https://snapshot.debian.org/mr/package/$1/$2/srcfiles?fileinfo=1
    curl -fsSL --retry 3 -A "swirlgate-source-archive" -o "$3/.srcfiles.json" "$api" || return 1
    for h in $(jq -r '.result[].hash' "$3/.srcfiles.json"); do
        fn=$(jq -r --arg h "$h" '.fileinfo[$h][0].name' "$3/.srcfiles.json")
        curl -fsSL --retry 3 -A "swirlgate-source-archive" -o "$3/$fn" "https://snapshot.debian.org/file/$h" || return 1
        [ "$(sha1sum "$3/$fn" | cut -d' ' -f1)" = "$h" ] || { echo "snapshot file $fn does not match its hash" >&2; return 1; }
        sleep 1
    done
    rm -f "$3/.srcfiles.json"
}
: > "$work/tmp/fetched.tsv"      # source, version, how, dsc file name
: > "$work/tmp/FALLBACKS.txt"
: > "$work/tmp/MISSING.txt"
while IFS='	' read -r s v why; do
    d=$work/dl/$s/$(echo "$v" | tr ':' '_')
    mkdir -p "$d"
    dsc=$(ls "$d"/*.dsc 2>/dev/null | head -n1 || true)
    how=cached
    [ ! -f "$d/.how" ] || how=$(cat "$d/.how")
    if [ -z "$dsc" ] || ! check_dsc "$d" "$(basename "$dsc")"; then
        rm -f "$d"/* 2>/dev/null || true
        how=mirror
        if ! (cd "$d" && aptopt -q source --download-only --only-source "$s=$v" >/dev/null 2>&1); then
            rm -f "$d"/* 2>/dev/null || true
            how=snapshot
            if snapshot_fetch "$s" "$v" "$d"; then
                echo "$s $v: not on the mirrors, taken from snapshot.debian.org" >> "$work/tmp/FALLBACKS.txt"
            else
                how=missing
            fi
        fi
        dsc=$(ls "$d"/*.dsc 2>/dev/null | head -n1 || true)
        if [ "$how" != missing ] && { [ -z "$dsc" ] || ! check_dsc "$d" "$(basename "$dsc")"; }; then
            echo "$s $v: files do not match the .dsc checksums" >> "$work/tmp/MISSING.txt"
            how=missing
        fi
    fi
    [ "$how" = missing ] || echo "$how" > "$d/.how"
    if [ "$how" = missing ]; then
        echo "$s $v: could not be fetched (mirrors and snapshot.debian.org)" >> "$work/tmp/MISSING.txt"
        printf '%s\t%s\tMISSING\t-\n' "$s" "$v" >> "$work/tmp/fetched.tsv"
    else
        printf '%s\t%s\t%s\t%s\n' "$s" "$v" "$how" "$(basename "$dsc")" >> "$work/tmp/fetched.tsv"
    fi
    echo "  $s $v ($how)"
done < "$work/tmp/srcs.tsv"

# 4. Manifests. SOURCES.tsv: one line per source, with its files. MANIFEST.tsv: one line per binary on the medium.
mkdir -p "$work/pkg"
rm -rf "$work/pkg/$name"
P=$work/pkg/$name
mkdir -p "$P/sources" "$P/nonfree-copyright"
printf 'source\tsource_version\tfetched_from\twhy_included\tdsc_sha256\tfiles\n' > "$P/SOURCES.tsv"
: > "$P/SHA256SUMS.body"
while IFS='	' read -r s v how dscname; do
    why=$(awk -F'\t' -v s="$s" -v v="$v" '$1==s && $2==v {print $3}' "$work/tmp/srcs.tsv")
    if [ "$how" = MISSING ]; then
        printf '%s\t%s\tMISSING\t%s\t-\t-\n' "$s" "$v" "$why" >> "$P/SOURCES.tsv"
        continue
    fi
    d=$work/dl/$s/$(echo "$v" | tr ':' '_')
    mkdir -p "$P/sources/$s"
    files=$(cd "$d" && awk '/^Checksums-Sha256:/{f=1; next} /^[^ ]/{f=0} f && NF==3 {print $3}' "$dscname" | tr '\n' ' ')
    for f in $dscname $files; do
        ln -f "$d/$f" "$P/sources/$s/$f" 2>/dev/null || cp "$d/$f" "$P/sources/$s/$f"
        (cd "$P" && sha256sum "sources/$s/$f") >> "$P/SHA256SUMS.body"
    done
    printf '%s\t%s\t%s\t%s\t%s\t%s\n' "$s" "$v" "$how" "$why" "$(sha256sum "$d/$dscname" | cut -d' ' -f1)" "$dscname $files" >> "$P/SOURCES.tsv"
done < "$work/tmp/fetched.tsv"

printf 'binary\tbinary_version\tarch\tkind\ton_the_medium\tcomponent\tsource\tsource_version\tsource_files\tsource_sha256\tbuilt_using\n' > "$P/MANIFEST.tsv"
while IFS='	' read -r pkg ver arch kind path comp sname sver bu sec; do
    row=$(awk -F'\t' -v s="$sname" -v v="$sver" '$1==s && $2==v {print $6 "\t" $5}' "$P/SOURCES.tsv")
    files=${row%%	*}; sha=${row#*	}
    printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$pkg" "$ver" "$arch" "$kind" "$path" "$comp" "$sname" "$sver" "${files:--}" "${sha:--}" "$bu" >> "$P/MANIFEST.tsv"
done < "$work/tmp/bins.tsv"
( head -n1 "$P/MANIFEST.tsv"; tail -n +2 "$P/MANIFEST.tsv" | sort -t'	' -k1,1 -k2,2 ) > "$work/tmp/m" && mv "$work/tmp/m" "$P/MANIFEST.tsv"

# 5. Non-free and contrib: what each licence allows (the copyright file, included), whether the package holds
# firmware files, and whether the source is source or the vendor's binary. "Built from source" is evidence of
# two kinds only: a Built-Using entry, or a compiler named in the source's Build-Depends. Neither: the Debian
# source package carries the vendor's binaries, and the copyright file (and the source's WHENCE file, when
# there is one) says what the vendor allows.
printf 'binary\tbinary_version\tcomponent\tlicences\tfirmware_files\tsource\tsource_version\tsource_status\tcopyright\n' > "$P/NONFREE.tsv"
awk -F'\t' '$6 != "main" && $4 != "initrd"' "$work/tmp/bins.tsv" | while IFS='	' read -r pkg ver arch kind path comp sname sver bu sec; do
    deb=$work/iso/$path
    cr=$P/nonfree-copyright/${pkg}_copyright
    if ! dpkg-deb --fsys-tarfile "$deb" | tar -xOf - "./usr/share/doc/$pkg/copyright" > "$cr" 2>/dev/null || [ ! -s "$cr" ]; then
        rm -f "$cr"; lic="(no copyright file in the package)"; crp=-
    else
        lic=$(sed -n 's/^License: *//p' "$cr" | sed 's/[ ,].*//' | sort -u | tr '\n' ' ' | sed 's/ $//')
        [ -n "$lic" ] || lic="(not machine-readable: see the file)"
        crp=nonfree-copyright/${pkg}_copyright
    fi
    fw=$(dpkg-deb -c "$deb" | awk '$1 ~ /^-/ && $NF ~ /^\.\/(usr\/)?lib\/firmware\// && $NF !~ /\/\.[^\/]*$/' | wc -l)
    dd=$work/dl/$sname/$(echo "$sver" | tr ':' '_')
    bd=$(cat "$dd"/*.dsc 2>/dev/null | awk '/^Build-Depends/{f=1; print; next} /^[^ ]/{f=0} f')
    if [ "$bu" != - ]; then st="built from source (Built-Using: $bu)"
    elif echo "$bd" | grep -Eq '(^|[ ,])(gcc|g\+\+|clang|binutils|sdcc|[a-z0-9-]*-gcc|[a-z0-9-]*gcc-[0-9]+)([ ,(]|$)'; then st="built from source (Build-Depends names a compiler)"
    elif [ "$fw" -gt 0 ]; then st="firmware binaries: no sign of a build from source (no Built-Using, no compiler in Build-Depends); the vendor's binaries as Debian carries them, see the copyright file"
    else st="no firmware files in the package (scripts or tools)"
    fi
    printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$pkg" "$ver" "$comp" "$lic" "$fw" "$sname" "$sver" "$st" "$crp" >> "$P/NONFREE.tsv"
done

[ ! -s "$work/tmp/FALLBACKS.txt" ] || cp "$work/tmp/FALLBACKS.txt" "$P/FALLBACKS.txt"
[ ! -s "$work/tmp/MISSING.txt" ] || cp "$work/tmp/MISSING.txt" "$P/MISSING.txt"
n_src=$(tail -n +2 "$P/SOURCES.tsv" | wc -l)
cat > "$P/README.txt" <<EOF
Corresponding source of the swirlgate installer ISO $version ($(basename "$iso")).

The medium holds $n_all binary packages (.deb and .udeb in /pool and /firmware, plus the installer's own udebs
in its initrd): $n_src Debian source packages at the exact versions are in sources/<name>/ (each .dsc with the
files it lists). Debian's source files are as Debian publishes them, unchanged. swirlgate itself is on the
medium as swirlgate_${version}_all.deb (GPL-3.0-or-later); its source is the repository tagged for the release.

MANIFEST.tsv   one line per binary package: version, medium path, source package and version, the files, the
               sha256 of the .dsc, Built-Using
SOURCES.tsv    one line per source package: where it came from (mirror or snapshot.debian.org), why it is here
               (binary, built-using, README.source), the .dsc's sha256, the files
SHA256SUMS     every file in the tar (sha256sum -c SHA256SUMS, from this directory)
NONFREE.tsv    packages from non-free, non-free-firmware and contrib: licences named in the copyright file, the
               number of firmware files, whether the Debian source is source or the vendor's binary; the copyright
               files are in nonfree-copyright/
FALLBACKS.txt  sources taken from snapshot.debian.org (only if there are any); MISSING.txt (only if any could
               not be fetched at all)

Not in this archive: the packages the installer downloads from deb.debian.org during the install. They are not
on the medium; they come from Debian's mirrors directly to the box (sources: https://sources.debian.org/ and
https://snapshot.debian.org/).
EOF
( cd "$P" && cat SHA256SUMS.body && for f in README.txt MANIFEST.tsv SOURCES.tsv NONFREE.tsv FALLBACKS.txt MISSING.txt; do
      [ ! -f "$f" ] || sha256sum "$f"; done; for f in nonfree-copyright/*; do [ ! -f "$f" ] || sha256sum "$f"; done ) > "$P/SHA256SUMS.new"
mv "$P/SHA256SUMS.new" "$P/SHA256SUMS"; rm -f "$P/SHA256SUMS.body"

# 6. One uncompressed tar (the source tarballs are compressed already), its .sha256 a bare file name.
rm -f "$out/$name.tar"
tar --owner=0 --group=0 --numeric-owner -C "$work/pkg" -cf "$out/$name.tar" "$name"
( cd "$out" && sha256sum "$name.tar" ) | tee "$out/$name.tar.sha256"
echo "$n_all binaries, $n_src sources, $(du -h "$out/$name.tar" | cut -f1)"
[ ! -s "$work/tmp/FALLBACKS.txt" ] || { echo "from snapshot.debian.org:"; cat "$work/tmp/FALLBACKS.txt"; }
if [ -s "$work/tmp/MISSING.txt" ]; then echo "NOT FETCHED:" >&2; cat "$work/tmp/MISSING.txt" >&2; exit 1; fi
# The downloads are removed; KEEP_WORK=1 keeps them for a re-run (they are checked again against the .dsc).
[ "${KEEP_WORK:-0}" = 1 ] || rm -rf "$work"
