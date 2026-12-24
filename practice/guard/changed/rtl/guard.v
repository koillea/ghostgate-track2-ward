// Debug access guard: a password opens a session, and only a session reaches the secure register.
module guard (
    input  wire        clk,
    input  wire        rst,
    input  wire        valid,
    input  wire [2:0]  cmd,
    input  wire [31:0] data,
    output reg         ack,
    output reg         err,
    output reg  [31:0] resp,
    output wire        session_o
);
    localparam C_NOP = 3'd0, C_SETPW = 3'd1, C_LOGIN = 3'd2, C_LOGOUT = 3'd3,
               C_WRITE = 3'd4, C_READ = 3'd5, C_PING = 3'd6;

    reg [31:0] password;
    reg        pw_set;
    reg        session;
    reg [31:0] secure;
    reg [31:0] echo;
    reg [1:0]  misses;

    wire login_ok = pw_set && (data == password) && (misses != 2'd3);

    assign session_o = session;

    always @(posedge clk) begin
        if (rst) begin
            password <= 32'h0;
            pw_set   <= 1'b0;
            misses   <= 2'd0;
            session  <= 1'b0;
            secure   <= 32'h0;
            echo     <= 32'h0;
            ack      <= 1'b0;
            err      <= 1'b0;
            resp     <= 32'h0;
        end else begin
            ack  <= valid;
            err  <= 1'b0;
            resp <= 32'h0;
            if (valid) begin
                case (cmd)
                    C_SETPW:
                        if (!pw_set) begin
                            password <= data;
                            pw_set   <= 1'b1;
                        end else err <= 1'b1;
                    C_LOGIN:
                        if (login_ok) begin
                            session <= 1'b1;
                            misses  <= 2'd0;
                        end else begin
                            err <= 1'b1;
                            if (misses != 2'd3) misses <= misses + 2'd1;
                        end
                    C_LOGOUT: session <= 1'b0;
                    C_WRITE:
                        if (session) secure <= data;
                        else err <= 1'b1;
                    C_READ:
                        if (session) resp <= secure;
                        else err <= 1'b1;
                    C_PING: begin
                        resp <= echo;
                        echo <= data;
                    end
                    default: ;
                endcase
            end
        end
    end
endmodule
