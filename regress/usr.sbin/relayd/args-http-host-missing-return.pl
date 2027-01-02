# test that an HTTP/1.0 request without Host header is rejected with
# 400 Bad Request when a url rule needs it and "return error" is set

use strict;
use warnings;

our %args = (
    client => {
	func => sub {
	    my $self = shift;
	    my @request = (
		"GET /1 HTTP/1.0",
		"",
	    );
	    print STDERR map { ">>> $_\n" } @request;
	    print map { "$_\r\n" } @request;
	    IO::Handle::flush(\*STDOUT);
	    http_response($self, 1);
	},
	http_vers => ["1.0"],
	httpnok => 1,
	nocheck => 1,
	loggrep => {
	    qr/^<<< HTTP\/1.0 400 Bad Request$/ => 1,
	},
    },
    relayd => {
	protocol => [ "http",
	    'return error',
	    'match url log',
	],
	loggrep => {
	    qr/Bad Request \(400 Bad Request\)/ => 1,
	},
    },
    server => {
	func => \&http_server,
	noserver => 1,
	nocheck => 1,
    },
);

1;
