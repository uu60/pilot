# package_pilot_sw.tcl <xo_path> -- package pilot_sw_krnl as a Vitis RTL kernel.
# Run from rtl/u55c:  vivado -mode batch -source package_pilot_sw.tcl -tclargs pilot_sw.xo
set xo [lindex $::argv 0]
set part xcu55c-fsvh2892-2L-e
set here [file normalize "."]
set rtl  [file normalize ".."]
set tmp  "$here/tmp_pack"
set pkg  "$here/packaged_pilot_sw"
file delete -force $tmp $pkg $xo
create_project -force pack $tmp -part $part
add_files -norecurse [list $rtl/pilot_pkg.sv $rtl/pilot_switch_top.sv $rtl/pilot_switch_cmac_top.sv \
    $rtl/bmt_pregen.v $rtl/bmt_gfmul2.v $rtl/drbg_aes_ctr.v $rtl/aes128_round_fpga.v $rtl/aes128_pipe_kt.v \
    $rtl/aes128_key_expansion_fpga.v $rtl/aes_func.v $rtl/ghash_single_cycle_fpga.v $rtl/pilot_siv_tag.v \
    $here/pilot_sw_krnl.v]
set_property file_type SystemVerilog [get_files *.sv]
add_files -fileset constrs_1 -norecurse $here/pilot_sw.xdc
set_property top pilot_sw_krnl [current_fileset]
update_compile_order -fileset sources_1

ipx::package_project -root_dir $pkg -vendor pilot -library kernel -taxonomy /KernelIP -import_files -set_current false
ipx::unload_core $pkg/component.xml
ipx::edit_ip_in_project -upgrade true -name tmp_edit -directory $pkg $pkg/component.xml
set c [ipx::current_core]
set_property core_revision 1 $c
foreach up [ipx::get_user_parameters] { ipx::remove_user_parameter [get_property NAME $up] $c }
set_property sdx_kernel true $c
set_property sdx_kernel_type rtl $c
ipx::create_xgui_files $c
foreach clk {ap_clk ap_clk_2} {
    if {[llength [ipx::get_bus_interfaces $clk -of_objects $c]] == 0} { ipx::add_bus_interface $clk $c }
    set bi [ipx::get_bus_interfaces $clk -of_objects $c]
    set_property abstraction_type_vlnv xilinx.com:signal:clock_rtl:1.0 $bi
    set_property bus_type_vlnv xilinx.com:signal:clock:1.0 $bi
    if {[llength [ipx::get_port_maps CLK -of_objects $bi]] == 0} { ipx::add_port_map CLK $bi }
    set_property physical_name $clk [ipx::get_port_maps CLK -of_objects $bi]
}
foreach b {s_axis_0 m_axis_0 s_axis_1 m_axis_1 s_axi_control} {
    ipx::associate_bus_interfaces -busif $b -clock ap_clk $c
}
set_property xpm_libraries {XPM_CDC XPM_MEMORY XPM_FIFO} $c
set_property supported_families { } $c
set_property auto_family_support_level level_2 $c
ipx::update_checksums $c
ipx::check_integrity -kernel $c
ipx::save_core $c
close_project -delete
package_xo -xo_path $xo -kernel_name pilot_sw -ip_directory $pkg -kernel_xml $here/kernel.xml
puts "PACKAGED $xo"
