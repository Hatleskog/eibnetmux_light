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
 */


#include <stdio.h>
#include <stdarg.h>
#include <stdlib.h>
#include <sys/types.h>
#include <string.h>
#include <strings.h>
#include <syslog.h>
#include <time.h>
#include <sys/time.h>
#include <pthread.h>

#include "eibnetmux.h"
#include "include/log.h"


/*
 * Global variables
 */
void    *logModuleMain = NULL;
void    *logModuleConfig = NULL;
void    *logModuleEIBnetClient = NULL;
void    *logModuleEIBnetServer = NULL;


/*
 * Local variables
 *
 * Built-in replacement for the zLogger library: one destination,
 * syslog: or stderr (e.g. the systemd journal).
 */
typedef struct {
    const char  *name;
} sLogModule;

typedef enum { destStderr, destSyslog } eLogDest;

static unsigned int     logLevel;
static eLogDest         destType = destStderr;
static pthread_mutex_t  logLock = PTHREAD_MUTEX_INITIALIZER;   // serializes output

static sLogModule       modMain             = { "Main" };
static sLogModule       modConfig           = { "Config" };
static sLogModule       modEIBnetClient     = { "EIBnet/IP Client" };
static sLogModule       modEIBnetServer     = { "EIBnet/IP Server" };


/*
 * Local functions
 */
static const char   *levelName( unsigned int level );
static void         logOutput( unsigned int level, const char *line_with_time, const char *line_no_time );


/*
 * messages
 */
static char *messages[] = {
    /* msgInitPth           */      "Unable to initialize pth library - aborting: %s",
    /* msgInitThread        */      "Unable to create required thread: %s",
    /* msgInitNetwork       */      "Unable to retrieve my own IP address",
    /* msgStartup           */      "%s %s started - KNX IP interface %s:%d, KNXnet/IP server %s:%d",
    /* msgStartupEIBnetServer */    "EIBnet/IP Server started",
    /* msgStartupEIBClient  */      "Client started",
    /* msgShutdown          */      "Shutdown",
    /* msgStopped           */      "%s %s stopped",
    /* msgShutdownSignal    */      "Shutdown requested (%s)",
    /* msgMemory            */      "Out of memory: %s",
    /* msgEIBnetClientNoAddress */  "Client cannot determine valid source ip address to communicate with server - connection cannot be established (%d)",
    /* msgEIBnetClientHeartbeat */  "Heartbeat failure - connection closed",
    /* msgEIBnetNoAck       */      "No acknowledgement on %s (channel %d) - disconnected",
    /* msgEIBnetNoSourceIP  */      "Unable to determine valid source ip address to communicate with peer (%d)",
    /* msgEIBnetSocket      */      "Creating socket failed: %d",
    /* msgEIBnetTunnelEstablished */ "Tunnelling connection established with %s",
    /* msgEIBnetLoopbackEstablished */ "Tunnelling connection established, looping back to myself",
    /* msgEIBnetNoMCast     */      "Unable to activate multicast receiver - searching will not work (%d - %s)",
    /* msgEIBnetBadType     */      "Unsupported connection type requested: %s",
    /* msgEIBnetTypeBlocked */      "Client connection currently on type %02x - request for type %02x (%s) blocked - other clients still active",
    /* msgIpAddress         */      "My IP address: %s",
    /* msgFrameSent         */      "Frame sent to %s:%d - %s",
    /* msgFrameReceived     */      "Frame received from: %s:%d - %s",
    /* msgTransportConnection */    "Transport connection: %s",
};


char *logInit( void )
{
    logModuleMain         = &modMain;
    logModuleConfig       = &modConfig;
    logModuleEIBnetClient = &modEIBnetClient;
    logModuleEIBnetServer = &modEIBnetServer;
    return( NULL );
}


const char *logGetName( void *l )
{
    return( (l != NULL) ? ((sLogModule *)l)->name : "-" );
}


void logSetLevel( unsigned int level )
{
    logLevel = level;
}



static int syslogFacility( const char *name )
{
    static const struct { const char *name; int facility; } facilities[] = {
        { "user", LOG_USER }, { "mail", LOG_MAIL }, { "daemon", LOG_DAEMON }, { "auth", LOG_AUTH },
        { "lpr", LOG_LPR }, { "news", LOG_NEWS }, { "uucp", LOG_UUCP }, { "cron", LOG_CRON },
        { "authpriv", LOG_AUTHPRIV }, { "ftp", LOG_FTP }, { NULL, 0 }
    };
    int     loop;

    for( loop = 0; facilities[loop].name != NULL; loop++ ) {
        if( strcasecmp( name, facilities[loop].name ) == 0 ) return( facilities[loop].facility );
    }
    if( strncasecmp( name, "local", 5 ) == 0 && name[5] >= '0' && name[5] <= '7' && name[6] == '\0' ) {
        return( LOG_LOCAL0 + ((name[5] - '0') << 3) );
    }
    return( -1 );
}


char *logSetDest( char *dest )
{
    int             facility;

    if( dest == NULL ) return( "no log destination" );
    if( strcasecmp( dest, "stderr" ) == 0 || strcasecmp( dest, "stderr:" ) == 0 ) {
        // e.g. under systemd (Type=simple): stderr goes to the journal
        destType = destStderr;
        setvbuf( stderr, NULL, _IOLBF, 0 );
    } else if( strncasecmp( dest, "syslog:", 7 ) == 0 ) {
        destType = destSyslog;
        if( (facility = syslogFacility( &dest[7] )) < 0 ) return( "unknown syslog facility" );
        openlog( PROGRAM_NAME, LOG_ODELAY, facility );
    } else {
        return( "unknown log destination (use syslog:facility or stderr)" );
    }
    return( NULL );
}


unsigned int logGetLevel( void )
{
    return( logLevel );
}



static const char *levelName( unsigned int level )
{
    switch( level ) {
        case zlogLevelInfo:     return( "INF" );
        case zlogLevelVerbose:  return( "INF" );
        case zlogLevelWarning:  return( "WRN" );
        case zlogLevelError:    return( "ERR" );
        case zlogLevelCritical: return( "CRT" );
        case zlogLevelFatal:    return( "FAT" );
        case zlogLevelNotice:   return( "NTC" );
        case zlogLevelDebug:    return( "DEB" );
        case zlogLevelTrace:    return( "TRC" );
        case zlogLevelCustom0:  return( "TRS" );
        default:                return( "UNK" );
    }
}


static int syslogPriority( unsigned int level )
{
    switch( level ) {
        case zlogLevelWarning:  return( LOG_WARNING );
        case zlogLevelError:    return( LOG_ERR );
        case zlogLevelCritical: return( LOG_CRIT );
        case zlogLevelFatal:    return( LOG_ALERT );
        case zlogLevelNotice:   return( LOG_NOTICE );
        case zlogLevelInfo:
        case zlogLevelVerbose:  return( LOG_INFO );
        default:                return( LOG_DEBUG );
    }
}


static void logOutput( unsigned int level, const char *line_with_time, const char *line_no_time )
{
    switch( destType ) {
        case destStderr:
            fprintf( stderr, "%s\n", line_with_time );
            break;
        case destSyslog:
            syslog( syslogPriority( level ), "%s", line_no_time );
            break;
    }
}


static void vlog( void *l, unsigned int level, int msgid, const char *fmt, va_list ap )
{
    char            text[2048];
    char            line[2200];
    char            *body;
    struct timeval  tv;
    struct tm       tm;
    int             n;

    if( (logLevel & level) == 0 && !(level == zlogLevelNotice && logLevel != 0) ) return;

    vsnprintf( text, sizeof( text ), fmt, ap );
    gettimeofday( &tv, NULL );
    localtime_r( &tv.tv_sec, &tm );
    n = snprintf( line, sizeof( line ), "%04d/%02d/%02d %02d:%02d:%02d.%03d - ",
                  tm.tm_year + 1900, tm.tm_mon + 1, tm.tm_mday, tm.tm_hour, tm.tm_min, tm.tm_sec,
                  (int)(tv.tv_usec / 1000) );
    body = &line[n];
    snprintf( body, sizeof( line ) - n, "%s - %d - %s - %s", levelName( level ), msgid, logGetName( l ), text );

    pthread_mutex_lock( &logLock );
    logOutput( level, line, body );
    pthread_mutex_unlock( &logLock );
}


void log_message( void *l, unsigned int level, int msgid, ... )
{
    char        *msg;
    va_list     ap;
    
    va_start( ap, msgid );
    
    // - message
    if( msgid == -1 ) {
        // debug message
        msg = va_arg( ap, char * );
    } else {
        msg = messages[msgid];
    }
    vlog( l, level, msgid, msg, ap );
    va_end( ap );
}

