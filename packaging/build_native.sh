#!/usr/bin/env bash
# Cross-compile capstone, keystone and unicorn for Android. usage: build_native.sh <lib> <abi>
# On Windows (Git Bash) unicorn also needs PKG_CONFIG set to a stub script that exits 0.
set -e
root=${DECOMPX_BUILD:?set to a folder with src/ holding the unpacked engine sources}
sdk=$(cygpath -m "${ANDROID_HOME:?}")
ndk=$sdk/ndk/27.0.12077973
cmake=$sdk/cmake/3.22.1/bin/cmake.exe
ninja=$sdk/cmake/3.22.1/bin/ninja.exe
lib=$1 abi=$2
case $lib in
  capstone) src=$root/src/capstone-5.0.9/src; target=capstone_shared
            extra="-DBUILD_SHARED_LIBS=ON -DCAPSTONE_BUILD_SHARED=ON -DCAPSTONE_BUILD_TESTS=OFF -DCAPSTONE_BUILD_CSTOOL=OFF" ;;
  keystone) src=$root/src/keystone-engine-0.9.2/src; target=keystone
            extra="-DBUILD_SHARED_LIBS=ON -DBUILD_LIBS_ONLY=ON -DCMAKE_POLICY_DEFAULT_CMP0057=NEW -DLLVM_TARGETS_TO_BUILD=all -DPYTHON_EXECUTABLE=$(command -v python)" ;;
  unicorn)  src=$root/src/unicorn-2.1.4/src; target=unicorn
            extra="-DBUILD_SHARED_LIBS=ON -DUNICORN_BUILD_TESTS=OFF" ;;
esac
out=$root/obj/$lib-$abi
"$cmake" -S "$(cygpath -m $src)" -B "$(cygpath -m $out)" -G Ninja -DCMAKE_MAKE_PROGRAM=$ninja \
  -DCMAKE_TOOLCHAIN_FILE=$ndk/build/cmake/android.toolchain.cmake -DANDROID_ABI=$abi -DANDROID_PLATFORM=android-24 \
  "-DCMAKE_C_FLAGS=-ffile-prefix-map=$(cygpath -m $root)=." "-DCMAKE_CXX_FLAGS=-ffile-prefix-map=$(cygpath -m $root)=." \
  -DANDROID_STL=c++_static -DCMAKE_BUILD_TYPE=Release -DCMAKE_SHARED_LINKER_FLAGS=-Wl,-z,max-page-size=16384 $extra >$root/obj/$lib-$abi.cfg.log 2>&1
"$cmake" --build "$(cygpath -m $out)" --target $target -j 12 >$root/obj/$lib-$abi.build.log 2>&1
mkdir -p $root/jni/$abi
so=$(find $out -name "lib$lib.so*" -type f | head -1)
cp "$so" $root/jni/$abi/lib$lib.so
"$ndk/toolchains/llvm/prebuilt/windows-x86_64/bin/llvm-strip.exe" "$(cygpath -m $root/jni/$abi/lib$lib.so)"
ls -la $root/jni/$abi/lib$lib.so
