Description:
============

- The utility scripts available here are intended to be used to cross compile tssh for OpenWRT;
- They are tested with the following cross compiling environments:

  OpenWrt 25.12.6, OperWRT One
 
Prerequisites:
==============

- OpenWrt cross compiling environment, detailed instructions go beyond the purpose of this README file, check official online documentation for further details;
- OpenSSL bust be enabled in the cross compiling environment;
- OpenWrt machine must have the C++ standard library (libstdc++) and OpenSSL library installed:
```shell
apk update
apk add libstdcpp6
apk add libopenssl
```

Building:
=========

- Enter the 'build_opewrt' directory:
```shell
  cd build_opewrt
```
 
- Edit 'env_openwrt.sh' file:
```shell
  vi env_openwrt.sh 
```
  then chenge the line:
```shell
  export OPENWRT_ROOT="<OPEN_WRT_ROOT_PATH>"
```
  specifying the proper OpenWrt SDK root path in your system, instead of the "<OPEN_WRT_ROOT_PATH>" placeholder. For example:
```shell
    export OPENWRT_ROOT="/workspace/_CrossCompilig_OpenwrtOne/openwrt-25.12.6/"
```

- launch the building script:
```shell
  ./build_for_openwrt.sh
```

- The previous command will configure the building environment and start make, at the end you will find tssh in the current directory.

