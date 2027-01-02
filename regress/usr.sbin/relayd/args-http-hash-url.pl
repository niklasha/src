# test that a url hash rule works with a request that has no query

use strict;
use warnings;

our %args = (
    client => {
	func => \&http_client,
	path => "1",
    },
    relayd => {
	table => 1,
	protocol => [ "http",
	    'match request url hash "foo.bar/"',
	    'match request path log "/1"',
	],
	relay => 'forward to <table-$test> port $connectport',
	loggrep => {
	    qr/lost child/ => 0,
	},
    },
    server => {
	func => \&http_server,
    },
    len => 1,
);

1;
