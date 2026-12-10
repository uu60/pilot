#!/bin/bash
# build.sh -- package the kernel and link pilot_sw.xclbin (on the build server).
source /tools/Xilinx/Vitis/2024.1/settings64.sh
source /opt/xilinx/xrt/setup.sh
V=/home/du5/xup_vitis_network_example/Ethernet/_x.xilinx_u55c_gen3x16_xdma_3_202210_1
P=/opt/xilinx/platforms/xilinx_u55c_gen3x16_xdma_3_202210_1/xilinx_u55c_gen3x16_xdma_3_202210_1.xpfm
cd "$(dirname "$0")"
rm -f build.done
( vivado -mode batch -nojournal -nolog -source package_pilot_sw.tcl -tclargs pilot_sw.xo > package.log 2>&1 \
  && v++ -t hw --platform $P --save-temps --config link.ini --temp_dir build -l -o pilot_sw.xclbin \
       $V/cmac_0.xo $V/cmac_1.xo pilot_sw.xo -j 8 > link.log 2>&1 ); echo "EXIT=$?" > build.done
