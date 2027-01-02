# test that a control character in a header value is rejected

use strict;
use warnings;

our %args = (
    client => {
	func => sub {
	    my $self = shift;
	    my @request = (
		"GET /1 HTTP/1.1",
		"Host: foo.bar",
		"X-Test: a\x01b",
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
	    qr/^<<< HTTP\/1.0 400 Bad Request$/ => 1,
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
