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
 */


#include <stdio.h>
#include <sys/types.h>
#include <stdlib.h>
#include <unistd.h>
#include <errno.h>
#include <string.h>
#include <time.h>
#include <signal.h>
#include <arpa/inet.h>

#include "include/pthcompat.h"

#include "eibnetmux.h"
#include "include/log.h"
#include "include/eibnetip_private.h"

#define  THIS_MODULE    logModuleMain


/*
 * Global variables
 *
 * Globals are preferred in embedded systems
 */
uint8_t                  runMode;
sConfig                  config;
sShutdownHandlers        callbacks[shutdownEntries];     // register functions called upon shutdown
pth_t                    tid_main;
time_t                   startupTime;
int                      exitStatus = 0;         // 1 after a fatal error (see Shutdown())


/*
 * main()
 * 
 * start the EIBnet/IP client (tunnel to the KNX IP interface) and the EIBnet/IP server (for openHAB, ETS, ...),
 * then wait for SIGINT/SIGTERM and shut down cleanly (the tunnel is disconnected)
 * runs in the foreground: start it from systemd (Type=simple), which also takes care of user and logging
 */
int main(int argc, char **argv )
{
    pth_attr_t      thread_attr;
    sigset_t        signal_set;
    int             signal_id;
    int             loop;
    char            *errmsg;
    
    runMode = runStartup;
            
    for( loop = 0; loop < shutdownEntries; loop++ ) {
        callbacks[loop].flag = 0;
    }
    
    if( ConfigLoad( argc, argv ) != 0 ) {
        Usage( stderr, argv[0] );
        exit( -1 );
    }
    
    if( config.dump == TRUE ) {
        printf( "%s %s configuration\n", PROGRAM_NAME, VERSION );
        printf( "  KNX IP interface:  %s:%d\n", config.eibConnectionParam, ntohs( config.eibServerPort ));
        printf( "  KNXnet/IP server:  %s:%d\n", ip_addr( config.eib_ip, NULL ), config.eib_port );
        printf( "  own address (-A):  %s\n", (config.ip != 0) ? ip_addr( config.ip, NULL ) : "from routing table" );
        printf( "  log level:         %d\n", config.log_level );
        printf( "  log destination:   %s\n", config.log_dest );
        exit( 0 );
    }
    
    // initialize logger
    logSetLevel( config.log_level );
    if( (errmsg = logSetDest( config.log_dest )) != NULL ) {
        fprintf( stderr, "Unable to setup logging - aborting: %s: %s\n", errmsg, config.log_dest );
        exit( -1 );
    }
    if( (errmsg = logInit()) != NULL ) {
        fprintf( stderr, "Unable to setup logging - aborting: %s\n", errmsg );
        exit( -1 );
    }
    
    if( pth_init() != true ) {
        logFatal( THIS_MODULE, msgInitPth, strerror( errno  ));
        exit( -1 );
    }
    tid_main = pth_self();

    if( init_network() != 0 ) {
        logFatal( THIS_MODULE, msgInitNetwork );
        exit( -1 );
    }
    
    /* block signals */
    pth_sigmask( SIG_SETMASK, NULL, &signal_set);
    sigaddset( &signal_set, SIGINT );
    sigaddset( &signal_set, SIGPIPE );
    pth_sigmask( SIG_SETMASK, &signal_set, NULL );
    signal( SIGPIPE, SIG_IGN );
    signal( SIGHUP, SIG_IGN );          // nothing to reload
    signal( SIGUSR1, SIG_IGN );
    signal( SIGUSR2, SIG_IGN );
    
    {
        char    gw[BUFSIZE_IPADDR], srv[BUFSIZE_IPADDR];
        logNotice( THIS_MODULE, msgStartup, PROGRAM_NAME, VERSION, ip_addr( config.eibServerIP, gw ), ntohs( config.eibServerPort ),
                   ip_addr( config.eib_ip, srv ), config.eib_port );
    }
    logVerbose( THIS_MODULE, msgIpAddress, ip_addr( MyIpAddress, NULL ));
    
    // initialise
    for( loop = 0; loop <= EIBNETIP_MAXCONNECTIONS; loop++ ) {
        eibNetClearConnection( &eibcon[loop], 1 );
    }
    
    queueInit();        // also sets up one wake-up condition per forwarder thread (2.0.10)
    
    runMode = runNormal;
    startupTime = time( NULL );
    
    /*
     * startup client & server threads
     */
    thread_attr = pth_attr_new();
    pth_attr_set( thread_attr, PTH_ATTR_JOINABLE, FALSE );
    pth_attr_set( thread_attr, PTH_ATTR_NAME, "EIBnetClient" );
    if( pth_spawn( thread_attr, EIBnetClient, NULL ) == NULL ) {
        logFatal( THIS_MODULE, msgInitThread, "EIBnetClient" );
        exit( -2 );
    }
    pth_attr_set( thread_attr, PTH_ATTR_NAME, "EIBnetServer" );
    if( pth_spawn( thread_attr, EIBnetServer, NULL ) == NULL ) {
        logFatal( THIS_MODULE, msgInitThread, "EIBnetServer" );
        exit( -2 );
    }
    pth_attr_destroy( thread_attr );
    
    /*
     * this is the main thread, responsible to terminate the threading library pth
     * if user sends INT or TERM signal or a fatal error happens
     * this thread is signalled
     * until then, block on pth_sigwait()
     * our priority is raised first, so we get called immediately after signal is posted
     */
    thread_attr = pth_attr_of( pth_self());
    pth_attr_set( thread_attr, PTH_ATTR_PRIO, PTH_PRIO_MAX );
    pth_attr_destroy( thread_attr );
    sigemptyset( &signal_set );
    sigaddset( &signal_set, SIGINT );
    sigaddset( &signal_set, SIGTERM );
    pth_sigmask( SIG_UNBLOCK, &signal_set, NULL );
    logDebug( THIS_MODULE, "Waiting for signals: shutdown (SIGINT, SIGTERM)" );
    pth_sigwait( &signal_set, &signal_id );
    logNotice( THIS_MODULE, msgShutdownSignal, (exitStatus != 0) ? "fatal error" : (signal_id == SIGTERM) ? "SIGTERM" : (signal_id == SIGINT) ? "SIGINT" : "signal" );
    
    /*
     * clean up
     */
    for( loop = 0; loop < shutdownEntries; loop++ ) {
        if( callbacks[loop].flag == 1 ) {
            logDebug( THIS_MODULE, "shutdown module %d", loop );
            (*callbacks[loop].func)();
        }
    }
    configRelease();
    
    pth_kill();
    logNotice( THIS_MODULE, msgStopped, PROGRAM_NAME, VERSION );
    return( exitStatus );
}
