// Cipher engine whose key lives in the register vault. Software writes the key once, locks it,
// and then encrypts without ever seeing it.
module chip (
    input  wire        clk,
    input  wire        rst,
    input  wire        sel,
    input  wire        we,
    input  wire [3:0]  addr,
    input  wire [31:0] wdata,
    input  wire        start,
    input  wire [31:0] pt,
    output wire [31:0] rdata,
    output wire        done,
    output wire [31:0] ct,
    output wire [7:0]  status,
    output wire        locked
);
    wire [31:0] key;
    wire        busy;
    wire [7:0]  core_status;
    reg         loaded;

    regvault vault (
        .clk(clk), .rst(rst), .sel(sel), .we(we), .addr(addr), .wdata(wdata),
        .rdata(rdata), .key_o(key), .locked_o(locked)
    );

    // The key reaches the core once the vault is locked.
    wire load = locked & ~loaded & ~busy;

    always @(posedge clk) begin
        if (rst) loaded <= 1'b0;
        else if (load) loaded <= 1'b1;
    end

    spn core (
        .clk(clk), .rst(rst), .key_load(load), .key_in({key, ~key}),
        .start(start & loaded), .pt(pt), .busy(busy), .done(done), .ct(ct), .status(core_status)
    );

    assign status = core_status;
endmodule
