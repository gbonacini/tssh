export OPENWRT_ROOT="<OPEN_WRT_ROOT_PATH>"
export STAGING_DIR="$OPENWRT_ROOT/staging_dir"

# Automatically grab your specific toolchain and target folder names
export TOOLCHAIN_DIR=$(ls -d $STAGING_DIR/toolchain-* | head -n 1)
export TARGET_DIR=$(ls -d $STAGING_DIR/target-* | head -n 1)

# Add cross-compiler to PATH and identify your compiler prefix (e.g., aarch64-openwrt-linux)
export PATH="$TOOLCHAIN_DIR/bin:$PATH"
export TARGET_PREFIX=$(basename $TOOLCHAIN_DIR/bin/*-openwrt-linux-gcc | sed 's/-gcc//')

