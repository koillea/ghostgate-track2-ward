// Register block that holds a key for an on-chip consumer.
module regvault (
    input  wire        clk,
    input  wire        rst,
    input  wire        sel,
    input  wire        we,
    input  wire [3:0]  addr,
    input  wire [31:0] wdata,
    output reg  [31:0] rdata,
    output wire [31:0] key_o,
    output wire        locked_o
);
    localparam A_CTRL = 4'h0, A_KEY = 4'h4, A_STATUS = 4'h8, A_SCRATCH = 4'hc,
               A_VERSION = 4'he;

    reg        lock;
    reg        key_set;
    reg [31:0] key;
    reg [31:0] scratch;

    wire wr = sel & we;
    wire rd = sel & ~we;

    always @(posedge clk) begin
        if (rst) begin
            lock    <= 1'b0;
            key_set <= 1'b0;
            key     <= 32'h0;
            scratch <= 32'h0;
        end else if (wr) begin
            case (addr)
                A_CTRL:    lock <= lock | wdata[0];
                A_KEY:     if (!lock) begin
                               key     <= wdata;
                               key_set <= 1'b1;
                           end
                A_SCRATCH: scratch <= wdata;
                default:   ;
            endcase
        end
    end

    always @(posedge clk) begin
        if (rst) rdata <= 32'h0;
        else if (rd) begin
            case (addr)
                A_CTRL:    rdata <= {31'h0, lock};
                A_STATUS:  rdata <= {30'h0, key_set, lock};
                A_SCRATCH: rdata <= scratch;
                A_VERSION: rdata <= 32'h0000_0102;
                default:   rdata <= 32'h0;
            endcase
        end
    end

    assign key_o    = key;
    assign locked_o = lock;
endmodule
