/*
 * eibnetmux - eibnet/ip multiplexer
 * Copyright (C) 2006-2009 Urs Zurbuchen <going_nuts@users.sourceforge.net>
 * Modified 2026 by Espen Hatleskog
 * 
 * This program is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation; either version 3 of the License, or
 * (at your option) any later version.
 * 
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 * 
 * You should have received a copy of the GNU General Public License
 * along with this program; if not, write to the Free Software
 * Foundation, Inc., 59 Temple Place, Suite 330, Boston, MA  02111-1307  USA
 *
 * configuration is read from the command line
 * usage is:
 *      eibnetmux [options] hostname[:port]
 * 
 * where:
 * hostname[:port]                      defines remote eibnet/ip tunneling server with default port of 3671
 * 
 * options:
 * <client services>
 * -s --eib_server[=[ip][:port]]        activate eibnet/ip server       default: no (0.0.0.0:3671)
 * -t --tcp_server[=[ip][:port]]        activate tcp server             default: no (0.0.0.0:4390)
 * -u --unix_server[=path]              activate unix socket server     default: no (/tmp/eibnetmux)
 * -e --eibd_server[=[ip][:port]]       activate eibd server            default: no (0.0.0.0:6720)
 * 
 * -c --maxsocketclients=maximum        set maximum number of socket clients
 *                                                                      default: 20
 * 
 * <logging>
 * -l --log_level=level                 set log level                   default: none
 *                                      names (2.0.12): fatal, critical, error, warning, info, verbose,
 *                                      debug, trace = that level and everything more severe;
 *                                      trace-client, trace-server, trace-socket, trace-eibd = one category;
 *                                      none; combine with ',' (e.g. warning,trace-server)
 *                                      or a number (bitmask, each bit enables one level only):
 *                                      60 = warning, error, critical and fatal = 'warning'
 * -L --log_dest=(udp: | syslog: | file:)parameter | stderr             default: file:/var/log/eibnetmux.log
 *                                      set log destination (protocol, host:port, filename)
 * -r --ring_level=level                set levels logged to ring buffer default: 128
 * -R --ring_size=kilobytes             set size of debug ring buffer   default: 32
 * 
 * <behaviour>
 * -d --daemon                          run as daemon                   default: no
 * -i --user=username|uid               run process as user             default: -
 * -g --group=groupname|gid                        and group            default: -
 *                                      (2.0.13: an unknown name is an error)
 * -p --pidfile=file                    file to write pid to            default: -
 * -A --address=ip-address              fixed IP address to use         default: -
 * -Q --dump                            print configuration and exit
 * -V --version                         print version and exit
 * -h --help                            print usage and exit
 *
 * loopback (no KNX interface): hostname = this eibnetmux's own eibnet/ip server (-s)
 *
 * KNXnet/IP frame order and sequence counter handling is always strict (2.0.11; -X/--strict_eibnet removed):
 * one unacknowledged frame per connection, in order; repeated frames acknowledged but not forwarded twice;
 * out-of-sequence frames discarded
 */

#include "config.h"

#include <stdio.h>
#include <sys/types.h>
#include <stdlib.h>
#include <unistd.h>
#include <getopt.h>
#include <string.h>
#include <libgen.h>
#include <ctype.h>
#include <pwd.h>
#include <grp.h>
#include <errno.h>
#include <limits.h>
#include <netdb.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <errno.h>
#include <limits.h>

#include "eibnetmux.h"
#include "include/log.h"
#include "include/eibnetip_private.h"


#define  THIS_MODULE    logModuleConfig


/*
 * function declarations
 */
static int              configParseIPPort( char *arg, uint32_t *p_ip, uint16_t *p_port, uint16_t default_port );


static struct option option_list[] = {
    { "version",    0, NULL, 'V' },
    { "eib_server", 2, NULL, 's' },
    { "daemon",     0, NULL, 'd' },
    { "user",       1, NULL, 'i' },
    { "group",      1, NULL, 'g' },
    { "log_level",  1, NULL, 'l' },
    { "log_dest",   1, NULL, 'L' },
    { "ring_level", 1, NULL, 'r' },
    { "ring_size",  1, NULL, 'R' },
    { "pidfile",    1, NULL, 'p' },
    { "address",    1, NULL, 'A' },
    { "dump",       0, NULL, 'Q' },
    { "help",       0, NULL, 'h' },
    { 0, 0, 0, 0 },                         // must be last entry, marks end of array
};

/*
 * log level names (2.0.12)
 * - ladder names: that level and everything more severe
 * - trace-*: one trace category each
 * names and decimal numbers (bitmask, as before) can be combined with ','; the values are or'ed
 * 64 (user, never used) and 4096 (memory, empty macro) have no name
 */
typedef struct _sLogLevelName {
    char            *name;
    unsigned int    mask;
} sLogLevelName;

#define LOG_LADDER_FATAL    (zlogLevelFatal)
#define LOG_LADDER_CRITICAL (LOG_LADDER_FATAL    | zlogLevelCritical)
#define LOG_LADDER_ERROR    (LOG_LADDER_CRITICAL | zlogLevelError)
#define LOG_LADDER_WARNING  (LOG_LADDER_ERROR    | zlogLevelWarning)
#define LOG_LADDER_INFO     (LOG_LADDER_WARNING  | zlogLevelInfo)
#define LOG_LADDER_VERBOSE  (LOG_LADDER_INFO     | zlogLevelVerbose)
#define LOG_LADDER_DEBUG    (LOG_LADDER_VERBOSE  | zlogLevelDebug)
#define LOG_TRACE_ALL       (zlogLevelTrace | zlogLevelCustom0 | zlogLevelCustom1 | zlogLevelCustom2)

static sLogLevelName logLevelNames[] = {
    { "none",           0 },
    { "fatal",          LOG_LADDER_FATAL },                     // 32
    { "critical",       LOG_LADDER_CRITICAL },                  // 48
    { "error",          LOG_LADDER_ERROR },                     // 56
    { "warning",        LOG_LADDER_WARNING },                   // 60
    { "info",           LOG_LADDER_INFO },                      // 61
    { "verbose",        LOG_LADDER_VERBOSE },                   // 63
    { "debug",          LOG_LADDER_DEBUG },                     // 191
    { "trace",          LOG_LADDER_DEBUG | LOG_TRACE_ALL },     // 4031
    { "trace-client",   zlogLevelTrace },                       // 256
    { "trace-server",   zlogLevelCustom0 },                     // 512
    { "trace-socket",   zlogLevelCustom1 },                     // 1024
    { "trace-eibd",     zlogLevelCustom2 },                     // 2048
    { NULL, 0 }                             // must be last entry, marks end of array
};


/*!
 * \brief parse a log level: number, name or comma-separated list of both
 * 
 * \param       arg                 command line argument
 * \param       p_level             pointer to variable receiving the bitmask (unchanged on error)
 * 
 * \return                          0: ok, -1: error
 */
static int configParseLogLevel( const char *arg, unsigned int *p_level )
{
    char            *buf, *ptr, *token, *end;
    unsigned long   value;
    unsigned int    level = 0;
    int             loop;
    int             result = 0;
    
    if( arg == NULL || (buf = strdup( arg )) == NULL ) {
        return( -1 );
    }
    ptr = buf;
    while( (token = strsep( &ptr, "," )) != NULL ) {
        while( isspace( (unsigned char)*token )) token++;
        end = token + strlen( token );
        while( end > token && isspace( (unsigned char)end[-1] )) *--end = '\0';
        if( *token == '\0' ) {
            result = -1;                        // empty argument or empty list element
            break;
        }
        if( isdigit( (unsigned char)*token )) {
            errno = 0;
            value = strtoul( token, &end, 10 );
            if( *end != '\0' || errno != 0 || value > UINT_MAX ) {
                result = -1;
                break;
            }
            level |= (unsigned int)value;
            continue;
        }
        for( loop = 0; logLevelNames[loop].name != NULL; loop++ ) {
            if( strcasecmp( token, logLevelNames[loop].name ) == 0 ) {
                break;
            }
        }
        if( logLevelNames[loop].name == NULL ) {
            result = -1;
            break;
        }
        level |= logLevelNames[loop].mask;
    }
    free( buf );
    if( result == 0 ) {
        *p_level = level;
    }
    return( result );
}


static void configLogLevelError( const char *option, const char *arg )
{
    fprintf( stderr, "Invalid log level '%s' for %s\n"
                     "  use a number (bitmask) or names separated by ',':\n"
                     "  fatal, critical, error, warning, info, verbose, debug, trace (that level and everything more severe),\n"
                     "  trace-client, trace-server, trace-socket, trace-eibd (one trace category), none\n",
                     arg, option );
}


/*!
 * \brief parse a numeric user or group id (2.0.13)
 * 
 * \param       arg                 command line argument
 * \param       p_id                pointer to variable receiving the id
 * 
 * \return                          0: ok (only digits, no overflow), -1: not a number
 */
static int configParseNumericId( const char *arg, unsigned long *p_id )
{
    char            *end;
    unsigned long   value;
    
    if( arg == NULL || !isdigit( (unsigned char)arg[0] )) {
        return( -1 );
    }
    errno = 0;
    value = strtoul( arg, &end, 10 );
    if( errno != 0 || *end != '\0' || value > (unsigned long)INT_MAX ) {
        return( -1 );
    }
    *p_id = value;
    return( 0 );
}


void Usage( FILE *fp, char *progname )
{
    fprintf( fp, "Usage: %s [options] hostname[:port]\n"
                 "where:\n"
                 "  hostname[:port]                      KNX IP interface (KNXnet/IP tunnelling server), required;\n"
                 "                                       default port 3671\n"
                 "\n"
                 "options (attach optional arguments: --eib_server=:3672, or -s:3672 without '='):\n"
                 "<client services>\n"
                 "  -s --eib_server[=[ip][:port]]        activate eibnet/ip server       default: no, 0.0.0.0:3671\n"
                 "\n"
                 "<logging>\n"
                 "  -l --log_level=level                 set log level                   default: none\n"
                 "                                       fatal, critical, error, warning, info, verbose, debug, trace:\n"
                 "                                       that level and everything more severe (warning recommended)\n"
                 "                                       single trace categories: trace-client, trace-server,\n"
                 "                                       trace-socket, trace-eibd; combine with ',', e.g.\n"
                 "                                       warning,trace-server; none = nothing\n"
                 "                                       numbers (bitmask, as before) still work: 60 = warning\n"
                 "  -L --log_dest=udp:host:port          send log to udp receiver host @ port\n"
                 "  -L --log_dest=file:filename          write log to file               default: file:/var/log/eibnetmux.log\n"
                 "  -L --log_dest=syslog:facility        send log to syslog using facility\n"
                 "  -L --log_dest=stderr                 write log to stderr (systemd journal)\n"
                 "  -r --ring_level=level                levels kept in the ring buffer  default: 128 (debug only)\n"
                 "                                       (names or number as for --log_level)\n"
                 "  -R --ring_size=kilobytes             set size of debug ring buffer   default: 32\n"
                 "\n"
                 "<behaviour>\n"
                 "  -d --daemon                          run as daemon                   default: no\n"
                 "  -i --user=username|uid               run process as user             default: -\n"
                 "  -g --group=groupname|gid                        and group            default: -\n"
                 "  -p --pidfile=file                    file to write pid to            default: -\n"
                 "  -A --address=ip-address              own IP address in KNXnet/IP     default: from routing table\n"
                 "  -Q --dump                            print the configuration and exit\n"
                 "  -V --version                         print the version and exit\n"
                 "  -h --help                            print this help and exit\n"
                 "\n", basename( progname ));
}


int ConfigLoad( int argc, char **argv )
{
    int                 c;
    struct passwd       *pwd_entry;
    struct group        *grp_entry;
    struct in_addr      fixed_address;
    unsigned long       id;
    
    config.system_name        = strdup( basename( argv[0] ));
    config.hostname           = malloc( 64 );
    gethostname( config.hostname, 64 );
    config.ip                 = 0;
    config.eib_ip             = INADDR_ANY;
    config.eibConnectionType  = eibConEIBNetIPTunnel;
    config.tunnelmode         = 0;
    config.servers            = 0;
    config.daemon             = false;
    config.log_level          = 0;
    config.log_dest           = strdup( "file:/var/log/eibnetmux.log" );
    config.ring_size          = 32;
#ifdef WITH_MEMORY
    config.ring_level         = zlogLevelDebug + zlogLevelCustom3;
#else
    config.ring_level         = zlogLevelDebug;
#endif
    config.pidfile            = NULL;
    config.user               = 0;
    config.group              = 0;
    config.dump               = FALSE;
    
    
    opterr = 0;
    while( ( c = getopt_long( argc, argv, "Vs::p:di:g:l:L:r:R:A:Qh", option_list, NULL )) != -1 ) {
        switch( c ) {
            case 'V':
                printf( "eibnetmux version %s\n", VERSION );
                exit( 0 );
                break;
            case 's':
                config.servers |= SERVER_EIBNET;
                if( configParseIPPort( optarg, &config.eib_ip, &config.eib_port, EIBNETIP_PORT_NUMBER ) != 0 ) {
                    fprintf( stderr, "Invalid IP address specified for -s\n" );
                    return( -1 );
                }
                break;
            case 'd':
                config.daemon = true;
                break;
            case 'p':
                if( config.pidfile != NULL ) free( config.pidfile );
                config.pidfile = strdup( optarg );
                break;
            case 'i':
                // 2.0.13: an unknown user name is an error (before, it was ignored and eibnetmux kept running as root)
                setpwent();
                pwd_entry = getpwnam( optarg );
                if( pwd_entry != NULL ) {
                    config.user = pwd_entry->pw_uid;
                }
                endpwent();
                if( pwd_entry == NULL ) {
                    if( configParseNumericId( optarg, &id ) != 0 ) {
                        fprintf( stderr, "Unknown user '%s' for -i/--user (not in the user database and not a numeric uid)\n", optarg );
                        return( -1 );
                    }
                    config.user = (uid_t)id;
                }
                break;
            case 'g':
                // 2.0.13: an unknown group name is an error (before, it was ignored)
                setgrent();
                grp_entry = getgrnam( optarg );
                if( grp_entry != NULL ) {
                    config.group = grp_entry->gr_gid;
                }
                endgrent();
                if( grp_entry == NULL ) {
                    if( configParseNumericId( optarg, &id ) != 0 ) {
                        fprintf( stderr, "Unknown group '%s' for -g/--group (not in the group database and not a numeric gid)\n", optarg );
                        return( -1 );
                    }
                    config.group = (gid_t)id;
                }
                break;
            case 'l':
                if( configParseLogLevel( optarg, &config.log_level ) != 0 ) {
                    configLogLevelError( "-l/--log_level", optarg );
                    return( -1 );
                }
                break;
            case 'L':
                if( config.log_dest != NULL ) free( config.log_dest );
                config.log_dest = strdup( optarg );
                break;
            case 'r':
                if( configParseLogLevel( optarg, &config.ring_level ) != 0 ) {
                    configLogLevelError( "-r/--ring_level", optarg );
                    return( -1 );
                }
                break;
            case 'R':
                config.ring_size = atoi( optarg );
                break;
            case 'A':
                // inet_aton() returns non-zero on success (the test was inverted before 2.0.12)
                if( inet_aton( optarg, &fixed_address ) == 0 ) {
                    fprintf( stderr, "Invalid IP address '%s' for -A/--address\n", optarg );
                    return( -1 );
                } else {
                    fprintf( stderr, "Warning:\n" );
                    fprintf( stderr, "  You are overriding the standard source IP address determination mechanism.\n" );
                    fprintf( stderr, "  No check has been made for the validity of the specified IP address '%s'\n", optarg );
                    fprintf( stderr, "  It is up to you to make sure that this is the correct address.\n" );
                    fprintf( stderr, "  In particular, remember that this address is embedded in EIBnet/IP packets\n" );
                    fprintf( stderr, "  and peers expect your system to listen on it.\n" );
                    config.ip = fixed_address.s_addr;
                } 
                break;
            case 'Q':
                config.dump = TRUE;
                break;
            case 'h':
                Usage( stdout, argv[0] );
                exit( 0 );
                break;
            default:
                return( -1 );
                break;
        }
    }

    if( optind + 1 == argc ) {
        // get remote eibnet/ip tunneling server and setup IP/UDP addressing
        struct hostent  *h;
        uint32_t        *addr;
        char            *ptr;
        
        config.eibConnectionParam = strdup( argv[optind] );

        ptr = strchr( config.eibConnectionParam, ':' );
        if( ptr != NULL ) {
            *ptr++ = '\0';
        }
        
        // !!! use adns
        h = gethostbyname( config.eibConnectionParam );
        if( !h ) {
            logCritical( THIS_MODULE, msgEIBnetBadServer, config.eibConnectionParam );
            return( -1 );
        }
        addr = (uint32_t *)(h->h_addr_list[0]);
        config.eibServerIP = *addr;
        config.eibServerPort = htons( (ptr != NULL) ? atoi( ptr ) : EIBNETIP_PORT_NUMBER );
    } else {
        return( -1 );
    }
    
    return( 0 );
}


/*!
 * \brief release memory used by config
 */
void configRelease( void )
{
    if( config.system_name != NULL ) free( config.system_name );
    if( config.hostname != NULL ) free( config.hostname );
    if( config.eibConnectionParam != NULL ) free( config.eibConnectionParam );
    if( config.log_dest != NULL ) free( config.log_dest );
    if( config.pidfile != NULL ) free( config.pidfile );
}


/*!
 * \brief parse command line argument for [ address ][ :port ] 
 * 
 * \param       arg                 command line argument
 * \param       p_ip                pointer to variable receiving ip address
 * \param       p_port              pointer to variable receiving port
 * \param       default_port        default port if not defined
 * 
 * \return                          0: ok, <0: error
 */
static int configParseIPPort( char *arg, uint32_t *p_ip, uint16_t *p_port, uint16_t default_port )
{
    char            *ptr = NULL;
    struct in_addr  tmp_addr;
    
    if( arg != NULL ) {
        if( (ptr = strchr( arg, ':' )) != NULL ) {
            *ptr = '\0';
        }
        if( *arg != '\0' ) {
            if( inet_aton( arg, &tmp_addr ) != 0 ) {
                *p_ip = tmp_addr.s_addr;
            } else {
                return( -1 );
            }
        } else {
            *p_ip = INADDR_ANY;
        }
        if( ptr != NULL ) {
            *p_port = atoi( ptr +1 );
            *ptr = ':';
        } else {
            *p_port = default_port;
        }
    } else {
        *p_ip = INADDR_ANY;
        *p_port = default_port;
    }
    return( 0 );
}
