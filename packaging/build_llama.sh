#!/usr/bin/env bash
# usage: build_llama.sh <abi>. Cross-compile a self-contained llama-server for Android, packaged as a "library" so the app may run it.
set -e
root=${DECOMPX_BUILD:?folder holding a llama.cpp b12939 checkout}
sdk=${ANDROID_HOME:?}
ndk=$sdk/ndk/27.0.12077973
cmake=$sdk/cmake/3.22.1/bin/cmake.exe
ninja=$sdk/cmake/3.22.1/bin/ninja.exe
abi=$1
extra=
[ $abi = arm64-v8a ] && extra="-DGGML_CPU_ARM_ARCH=armv8.2-a+dotprod"
[ $abi = x86_64 ] && extra="-DGGML_AVX=OFF -DGGML_AVX2=OFF -DGGML_FMA=OFF -DGGML_F16C=OFF -DGGML_BMI2=OFF"
out=$root/obj/llama-$abi
m=$(cygpath -m $root)
mkdir -p $root/obj
"$cmake" -S $m/llama.cpp -B $(cygpath -m $out) -G Ninja -DCMAKE_MAKE_PROGRAM=$ninja \
  -DCMAKE_TOOLCHAIN_FILE=$ndk/build/cmake/android.toolchain.cmake -DANDROID_ABI=$abi -DANDROID_PLATFORM=android-26 \
  "-DCMAKE_C_FLAGS=-ffile-prefix-map=$m=." "-DCMAKE_CXX_FLAGS=-ffile-prefix-map=$m=." \
  -DANDROID_STL=c++_static -DCMAKE_BUILD_TYPE=Release -DCMAKE_SHARED_LINKER_FLAGS=-Wl,-z,max-page-size=16384 \
  -DCMAKE_EXE_LINKER_FLAGS=-Wl,-z,max-page-size=16384 -DBUILD_SHARED_LIBS=OFF -DGGML_NATIVE=OFF -DGGML_OPENMP=OFF \
  -DLLAMA_BUILD_TESTS=OFF -DLLAMA_BUILD_EXAMPLES=OFF -DLLAMA_CURL=OFF -DLLAMA_OPENSSL=OFF -DLLAMA_BUILD_UI=OFF \
  -DLLAMA_BUILD_WEBUI=OFF -DLLAMA_USE_PREBUILT_UI=OFF $extra > $root/obj/llama-$abi.cfg.log 2>&1
"$cmake" --build $(cygpath -m $out) --target llama-server -j 12 > $root/obj/llama-$abi.build.log 2>&1
mkdir -p $root/jni/$abi
cp $out/bin/llama-server $root/jni/$abi/libllama-server.so
"$ndk/toolchains/llvm/prebuilt/windows-x86_64/bin/llvm-strip.exe" "$m/jni/$abi/libllama-server.so"
ls -l $root/jni/$abi/libllama-server.so
