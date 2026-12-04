# test that the Host header is found regardless of the spelling of its
# name; field names are case-insensitive (RFC 9110 5.1) and HTTP/2
# gateways send "host" (RFC 9113 8.2).
# Every request must be routed like one with "Host": the url rule must
# not reject it with 400 Bad Request, the header rule must tag it, and
# $HOST must expand to the request's Host value.
# relayd used an uninitialized struct kv for the Host lookup, so whether
# this failed depended on stack garbage; build relayd with
# COPTS=-ftrivial-auto-var-init=pattern to make the old bug deterministic.

use strict;
use warnings;

my @names = qw(host HOST hOST Host);
my $len = 11;

our %args = (
    client => {
	func => sub {
	    my $self = shift;
	    foreach my $name (@names) {
		my @request = (
		    "GET /$len HTTP/1.1",
		    "$name: foo.bar",
		    "",
		);
		print STDERR map { ">>> $_\n" } @request;
		print map { "$_\r\n" } @request;
		IO::Handle::flush(\*STDOUT);
		http_response($self, $len);
	    }
	},
	http_vers => ["1.1"],
	nocheck => 1,
	loggrep => {
	    qr/^<<< HTTP\/1.1 200 OK$/ => scalar(@names),
	},
    },
    relayd => {
	protocol => [ "http",
	    'match url log',
	    'match request header "Host" value "foo.bar" tag hostcase',
	    'match request tagged hostcase header set "X-Host-Routed" '.
		'value "yes"',
	    'match request header set "X-Forwarded-Host" value "$HOST"',
	],
	loggrep => {
	    qr/Bad Request/ => 0,
	},
    },
    server => {
	func => \&http_server,
	nocheck => 1,
	loggrep => {
	    qr/^<<< X-Host-Routed: yes$/ => scalar(@names),
	    qr/^<<< X-Forwarded-Host: foo.bar$/ => scalar(@names),
	},
    },
);

1;
