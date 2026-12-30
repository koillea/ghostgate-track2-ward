module sbox4(input [3:0] x, output reg [3:0] y);
  always @(*) case (x)
    4'h0: y = 4'hC; 4'h1: y = 4'h5; 4'h2: y = 4'h6; 4'h3: y = 4'hB;
    4'h4: y = 4'h9; 4'h5: y = 4'h0; 4'h6: y = 4'hA; 4'h7: y = 4'hD;
    4'h8: y = 4'h3; 4'h9: y = 4'hE; 4'hA: y = 4'hF; 4'hB: y = 4'h8;
    4'hC: y = 4'h4; 4'hD: y = 4'h7; 4'hE: y = 4'h1; default: y = 4'h2;
  endcase
endmodule

module round16(input [15:0] s, input [15:0] k, output [15:0] o);
  wire [15:0] x = s ^ k;
  wire [15:0] y;
  sbox4 b0(.x(x[3:0]), .y(y[3:0]));
  sbox4 b1(.x(x[7:4]), .y(y[7:4]));
  sbox4 b2(.x(x[11:8]), .y(y[11:8]));
  sbox4 b3(.x(x[15:12]), .y(y[15:12]));
  assign o = {y[11:0], y[15:12]} ^ {y[7:0], y[15:8]};
endmodule

module spn16(input clk, input rst_n, input start, input [15:0] key, input [15:0] din,
             output reg [15:0] dout, output reg done, output reg fault);
  reg [15:0] s;
  reg [2:0] r;
  reg busy;
//@@CORE_DECL
  wire [15:0] main_o, shadow_o;
  round16 main(.s(s), .k(key ^ {13'd0, r}), .o(main_o));
  round16 shadow(.s(s), .k(key ^ {13'd0, r}), .o(shadow_o));
  always @(posedge clk) begin
    if (!rst_n) begin
      s <= 0; r <= 0; busy <= 0; done <= 0; dout <= 0; fault <= 0;
//@@CORE_RESET
    end else begin
      done <= 0;
//@@CORE_SEQ
      if (start && !busy) begin s <= din; r <= 0; busy <= 1; end
      else if (busy) begin
        if (main_o != shadow_o) fault <= 1;
        s <= main_o/*@@ROUND_MOD*/;
        r <= r + 3'd1/*@@STEP_MOD*/;
        if (r == 3'd3) begin busy <= 0; done <= 1; dout <= main_o ^ key; end
      end
    end
  end
endmodule

module mac16(input clk, input rst_n, input clear, input feed, input [15:0] word,
             input [15:0] key, output reg [15:0] tag);
  always @(posedge clk) begin
    if (!rst_n) tag <= 0;
    else if (clear) tag <= key;
    else if (feed) tag <= {tag[14:0], tag[15]} ^ word ^ (tag[15] ? key : 16'h0);
  end
endmodule

module host(input clk, input rst_n, input bus_we, input [3:0] bus_addr,
            input [15:0] bus_wdata, output reg [15:0] bus_rdata);
  reg [15:0] key1, key2, mkey, data, result;
  reg go, second, finished;
//@@DECL
  wire [15:0] mid, out, tag;
  wire done1, done2, fault1, fault2;
  spn16 inner(.clk(clk), .rst_n(rst_n), .start(go), .key(key1), .din(data),
              .dout(mid), .done(done1), .fault(fault1));
  spn16 outer(.clk(clk), .rst_n(rst_n), .start(second), .key(key2), .din(mid),
              .dout(out), .done(done2), .fault(fault2));
  mac16 mac(.clk(clk), .rst_n(rst_n), .clear(bus_we && bus_addr == 4'h6),
            .feed(bus_we && bus_addr == 4'h7), .word(bus_wdata), .key(mkey), .tag(tag));
  always @(posedge clk) begin
    if (!rst_n) begin
      key1 <= 0; key2 <= 0; mkey <= 0; data <= 0; result <= 0;
      go <= 0; second <= 0; finished <= 0;
//@@RESET
    end else begin
      go <= 0;
      second <= done1;
      if (done2) begin result <= out/*@@RESULT_MOD*/; finished <= 1; end
      if (bus_we) case (bus_addr)
        4'h0: begin go <= bus_wdata[0]; finished <= 0; end
        4'h1: key1 <= bus_wdata;
        4'h2: key2 <= bus_wdata;
        4'h3: data <= bus_wdata;
        4'h5: mkey <= bus_wdata;
        default: ;
      endcase
//@@SEQ
    end
  end
  always @(*) case (bus_addr)
//@@READ
    4'h0: bus_rdata = /*@@STATUS_PRE*/{13'd0, fault1 | fault2, 1'b0, finished};
    4'h4: bus_rdata = result;
    4'h8: bus_rdata = /*@@TAG_PRE*/tag;
    default: bus_rdata = 16'h0;
  endcase
endmodule
