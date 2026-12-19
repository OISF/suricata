>>>
POST / HTTP/1.1
Host: x
Transfer-Encoding: chunked

1
x
0
Host: y
Host: z
Cookie: a
Host: w


<<<
HTTP/1.1 200 OK
Content-Length: 0
