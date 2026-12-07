#!/usr/bin/perl
# Minimal HTTP/1.0 server for the transit tests.
#   GET .../echo... -> the server name, the client (as a container name when it is one of $PEERS) and the request head
#   GET /<file>   -> a file of the document root (PAC scripts, rulebooks)
# usage: web.pl PORT ROOT NAME   (PEERS: space separated container names to recognize)
use strict; use warnings; use IO::Socket::INET; use Socket;
my ($port, $root, $name) = @ARGV;
$SIG{CHLD} = 'IGNORE';
my $server = IO::Socket::INET->new(LocalPort => $port, Listen => 64, ReuseAddr => 1) or die "listen: $!";
print STDERR "web server listening on $port\n";
while (my $c = $server->accept) {
    next if fork;
    my $line = <$c> // exit;
    my $head = $line;
    while (my $h = <$c>) { last if $h =~ /^\r?\n$/; $head .= $h; }
    my (undef, $path) = split ' ', $line;
    $path =~ s/\?.*//;
    my ($status, $type, $out) = ('200 OK', 'text/plain', '');
    if ($path =~ m{/echo}) {
        my $peer = $c->peerhost;
        for my $candidate (split ' ', $ENV{PEERS} // '') {
            my $packed = gethostbyname($candidate) or next;
            $peer = $candidate if inet_ntoa($packed) eq $peer;
        }
        $out = "server: $name\npeer: $peer\n$head";
    } elsif ($path !~ m{\.\.} && open(my $f, '<', "$root$path")) {
        local $/; $out = <$f>;
        $type = 'application/x-ns-proxy-autoconfig' if $path =~ /\.pac$/;
        $type = 'application/json' if $path =~ /\.json$/;
    } else {
        ($status, $out) = ('404 Not Found', "not found\n");
    }
    print $c "HTTP/1.0 $status\r\nContent-Type: $type\r\nContent-Length: " . length($out) . "\r\nConnection: close\r\n\r\n$out";
    close $c;
    exit;
}
