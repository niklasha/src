# test that a request with more than 100 header fields is rejected

use strict;
use warnings;

our %args = (
    client => {
	func => sub {
	    my $self = shift;
	    my @request = (
		"GET /1 HTTP/1.1",
		"Host: foo.bar",
		(map { "X-Test-$_: $_" } (1..100)),
		"",
	    );
	    print STDERR map { ">>> $_\n" } @request;
	    print map { "$_\r\n" } @request;
	    IO::Handle::flush(\*STDOUT);
	    http_response($self, 1);
	},
	http_vers => ["1.1"],
	httpnok => 1,
	nocheck => 1,
	loggrep => {
	    qr/^<<< HTTP\/1.0 431 Request Header Fields Too Large$/ => 1,
	},
    },
    relayd => {
	protocol => [ "http", 'return error', 'pass' ],
    },
    server => {
	func => \&http_server,
	noserver => 1,
	nocheck => 1,
    },
);

1;
