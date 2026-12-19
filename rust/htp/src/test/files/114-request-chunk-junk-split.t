>>>
POST /1 HTTP/1.1
Host: myhost.lan
Transfer-Encoding: chunked

5
hello1
>>>

0

GET /2 HTTP/1.1
Host: myhost.lan


<<<
HTTP/1.1 200 OK
Content-Length: 2

ok
