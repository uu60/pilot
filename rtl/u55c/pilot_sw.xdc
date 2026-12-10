# pilot_sw_krnl: quasi-static register crossings between ap_clk and ap_clk_2.
# The xpm_fifo_axis and xpm_cdc_async_rst instances carry their own constraints.
set_false_path -to [get_cells -hier -filter {NAME =~ *stats_s1_reg*}]
set_false_path -to [get_cells -hier -filter {NAME =~ *cl_s1_reg*}]
set_false_path -to [get_cells -hier -filter {NAME =~ *tgl_s_reg[0]*}]
set_false_path -to [get_cells -hier -filter {NAME =~ *seed_c1_reg*}]
set_false_path -to [get_cells -hier -filter {NAME =~ *ftgl_s_reg[0]*}]
set_false_path -to [get_cells -hier -filter {NAME =~ *mode_c1_reg*}]
set_false_path -to [get_cells -hier -filter {NAME =~ *pto_c1_reg*}]
