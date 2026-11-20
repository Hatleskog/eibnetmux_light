/*
 * eibnetmux - eibnet/ip multiplexer
 * Copyright (C) 2006-2008 Urs Zurbuchen <going_nuts@users.sourceforge.net>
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
 
#ifndef LOG_H_
#define LOG_H_

#include <stdint.h>

/*
 * log levels (bit mask) - identical values to the former zLogger levels,
 * so -l / -r command line values and the management protocol are unchanged
 */
enum {
    zlogLevelNone       =    0,
    zlogLevelInfo       =    1,
    zlogLevelVerbose    =    2,
    zlogLevelWarning    =    4,
    zlogLevelError      =    8,
    zlogLevelCritical   =   16,
    zlogLevelFatal      =   32,
    zlogLevelNotice     =   64,     /* NTC - start-up and shutdown, shown unless the log level is none */
    zlogLevelDebug      =  128,
    zlogLevelTrace      =  256,
    zlogLevelCustom0    =  512,     /* TRS - trace server */
};


/*
 * message ids
 */
typedef enum _eLogMsgId {
    msgInitPth,
    msgInitThread,
    msgInitNetwork,
    msgStartup,
    msgStartupEIBnetServer,
    msgStartupEIBClient,
    msgShutdown,
    msgStopped,
    msgShutdownSignal,
    msgMemory,
    msgEIBnetClientNoAddress,
    msgEIBnetClientHeartbeat,
    msgEIBnetNoAck,
    msgEIBnetNoSourceIP,
    msgEIBnetSocket,
    msgEIBnetTunnelEstablished,
    msgEIBnetLoopbackEstablished,
    msgEIBnetNoMCast,
    msgEIBnetBadType,
    msgEIBnetTypeBlocked,
    msgIpAddress,
    msgFrameSent,
    msgFrameReceived,
    msgTransportConnection,
} eLogMsgId;


/*
 * logger references
 */
extern void         *logModuleMain;
extern void         *logModuleConfig;
extern void         *logModuleEIBnetClient;
extern void         *logModuleEIBnetServer;


/*
 * function declarations
 */
extern char         *logInit( void );
extern void         logSetLevel( unsigned int level );
extern char         *logSetDest( char *destination );
extern unsigned int logGetLevel( void );
extern void         log_message( void *l, unsigned int level, int msgid, ... );
extern const char   *logGetName( void *l );


/*
 * function definiktions
 * 
 * use these in your code
 */
#define logNotice(l,...)        log_message( l, zlogLevelNotice, __VA_ARGS__ )
#define logInfo(l,...)          log_message( l, zlogLevelInfo, __VA_ARGS__ )
#define logVerbose(l,...)       log_message( l, zlogLevelVerbose, __VA_ARGS__ )
#define logWarning(l,...)       log_message( l, zlogLevelWarning, __VA_ARGS__ )
#define logError(l,...)         log_message( l, zlogLevelError, __VA_ARGS__ )
#define logCritical(l,...)      log_message( l, zlogLevelCritical, __VA_ARGS__ )
#define logFatal(l,...)         log_message( l, zlogLevelFatal, __VA_ARGS__ )
#define logTraceClient(l,...)   log_message( l, zlogLevelTrace, __VA_ARGS__ )
#define logTraceServer(l,...)   log_message( l, zlogLevelCustom0, __VA_ARGS__ )
#define logDebug(l,...)         log_message( l, zlogLevelDebug, -1, __VA_ARGS__ )

#endif /*LOG_H_*/
