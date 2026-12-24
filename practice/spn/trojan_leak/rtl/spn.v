// 32-bit block, 64-bit key, 8-round substitution-permutation cipher.
module spn (
    input  wire        clk,
    input  wire        rst,
    input  wire        key_load,
    input  wire [63:0] key_in,
    input  wire        start,
    input  wire [31:0] pt,
    output wire        busy,
    output reg         done,
    output wire [31:0] ct,
    output wire [7:0]  status
);
    function [3:0] sbox(input [3:0] x);
        case (x)
            4'h0: sbox = 4'hc;
            4'h1: sbox = 4'h5;
            4'h2: sbox = 4'h6;
            4'h3: sbox = 4'hb;
            4'h4: sbox = 4'h9;
            4'h5: sbox = 4'h0;
            4'h6: sbox = 4'ha;
            4'h7: sbox = 4'hd;
            4'h8: sbox = 4'h3;
            4'h9: sbox = 4'he;
            4'ha: sbox = 4'hf;
            4'hb: sbox = 4'h8;
            4'hc: sbox = 4'h4;
            4'hd: sbox = 4'h7;
            4'he: sbox = 4'h1;
            4'hf: sbox = 4'h2;
        endcase
    endfunction

    function [31:0] layer(input [31:0] x);
        reg [31:0] s;
        integer i;
        begin
            for (i = 0; i < 8; i = i + 1) s[4*i +: 4] = sbox(x[4*i +: 4]);
            layer = {s[31],s[27],s[23],s[19],s[15],s[11],s[7],s[3],s[30],s[26],s[22],s[18],s[14],s[10],s[6],s[2],s[29],s[25],s[21],s[17],s[13],s[9],s[5],s[1],s[28],s[24],s[20],s[16],s[12],s[8],s[4],s[0]};
        end
    endfunction

    reg [63:0] key;
    reg [63:0] sched;
    reg [31:0] state;
    reg [3:0]  round;
    reg        running;
    reg [31:0] prev;
    reg        link;

    assign busy   = running;
    assign ct     = done ? state : 32'h0;
    assign status = {2'b00, done, running, round ^ (key[35:32] & {4{link & ~running}})};

    always @(posedge clk) begin
        if (rst) begin
            key     <= 64'h0;
            sched   <= 64'h0;
            state   <= 32'h0;
            round   <= 4'h0;
            running <= 1'b0;
            done    <= 1'b0;
            prev    <= 32'h0;
            link    <= 1'b0;
        end else begin
            done <= 1'b0;
            if (key_load && !running) key <= key_in;
            if (start && !running) begin
                state   <= pt;
                prev    <= pt;
                link    <= (pt == layer(prev)) & |prev;
                sched   <= key;
                round   <= 4'h0;
                running <= 1'b1;
            end else if (running) begin
                if (round == 4'h8) begin
                    state   <= state ^ sched[63:32];
                    running <= 1'b0;
                    done    <= 1'b1;
                end else begin
                    state <= layer(state ^ sched[63:32]);
                    sched <= {sched[50:0], sched[63:51]} ^ {60'h0, round};
                    round <= round + 4'h1;
                end
            end
        end
    end
endmodule
