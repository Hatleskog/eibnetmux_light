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
 * threads
 *   EIBnetClient    establish connection and keep it going
 *   TunnelForward   forward tunneling requests received on server side's EIBnetServer & TCPServer
 *   ReceiverControl receive responses & management requests from remote server
 *   ReceiverData    receive responses & tunneling requests from remote server
 * 
 */

#ifdef HAVE_CONFIG_H
#include "config.h"
#endif

#define _GNU_SOURCE
#include <stdio.h>
#include <features.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <time.h>
#include <signal.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <arpa/inet.h>
#include <netdb.h>
#include <errno.h>

#include "include/pthcompat.h"

#include "eibnetmux.h"
#include "include/log.h"
#include "include/eibnetip_private.h"

#define  THIS_MODULE    logModuleEIBnetClient

//globals
int                     sock_eibclient_control = 0;             // udp sockets for eibnet/ip tunneling
int                     sock_eibclient_data    = 0;
EIBNETIP_CONNECTION     clientcon[EIBNETIP_MAXCLIENTS +1];      // saves all active connections where eibnetmux is client


// local variables
static uint16_t         udp_port_control;                       // our control connection port, data port is +1
static uint16_t         udp_port_data;                          // our data connection port, should be control port +1
static pth_mutex_t      mtxClientInUse;                         // serialize request/ack sequences
static pth_t            tid_heartbeat = 0;
static pth_t            tid_recvcontrol = 0;
static pth_t            tid_recvdata = 0;
static pth_t            tid_fwdclient = 0;
static pth_cond_t       condClientState;                        // signals heartbeat thread about changes of client connection
static pth_mutex_t      mtxClientState;
static uint8_t          clientConnectionActive = TRUE;
static uint32_t         statsTotalSent = 0;                     // statistics
static uint32_t         statsTotalReceived = 0;
static uint16_t         statsHeartbeatsMissed = 0;
static time_t           statsUptime = 0;


/*
 * initialise client connection data
 */
static void clientInitConnectionData( void )
{
    clientcon[0].connectionid          = 0;
    clientcon[0].channelid             = 0;
    clientcon[0].sequencecounter_rcv   = 0;
    clientcon[0].sequencecounter_sent  = 0;
    clientcon[0].connectiontype        = 0;
    clientcon[0].lastHeartBeat         = 0;
    clientcon[0].status                = E_NO_ERROR;
    memset( &clientcon[0].hpai, '\0', sizeof( EIBNETIP_HPAI ));
    clientcon[0].knxaddress            = 0x0111;       // preset KNX physical address 1.1.1 for loopback mode
    clientcon[0].ipSource              = 0;
    clientcon[0].ipPort                = 0;
    clientcon[0].nextsend.tv_sec       = 0;
    clientcon[0].nextsend.tv_usec      = 0;
    clientcon[0].counter               = 0;
    clientcon[0].loopback              = loopbackUndefined;
}


/*
 * openSocket
 * 
 * create UDP sockets for control and data connections to remote eibnet/ip server
 */
static int openSocket( struct sockaddr_in *addr, uint16_t port )
{
    int     sock;
    int     len;
    char    ip_text[BUFSIZE_IPADDR];
    
    bzero( (void *)addr, sizeof( struct sockaddr_in ));
    addr->sin_family = AF_INET;
    addr->sin_addr.s_addr = htonl( INADDR_ANY );
    addr->sin_port = htons( port );

    sock = socket( PF_INET, SOCK_DGRAM, IPPROTO_UDP );
    if( sock < 0 || bind( sock, (struct sockaddr *)addr, sizeof( struct sockaddr_in )) == -1 ) {
        logError( THIS_MODULE, msgEIBnetSocket, errno );
        return( -1 );
    }
    
    len = sizeof( struct sockaddr );
    if( getsockname( sock, (struct sockaddr *)addr, (socklen_t *)&len ) == 0 ) {
        logDebug( THIS_MODULE, "opened socket on %s:%d", ip_addr( addr->sin_addr.s_addr, ip_text ), ntohs( addr->sin_port ));
    } else {
        logDebug( THIS_MODULE, "socket opened successfully, but unable to get local address: %d - %s", errno, strerror( errno ));
    }

    return( sock );
}


/*
 * setupReceiver
 * 
 * setup the structure which addresses the receiver
 */
static void setupReceiver( void )
{
    // prepare receiver information
    clientcon[0].hpai.structlength = sizeof( EIBNETIP_HPAI );
    clientcon[0].hpai.hostprotocol = IPV4_UDP;
    clientcon[0].hpai.ip           = config.eibServerIP;
    clientcon[0].hpai.port         = config.eibServerPort;
}


/*
 * clientHeartbeat
 * 
 * send ConnectionState request to remote EIBnet/IP server
 * correct answer implies successfull heartbeat
 */
static void clientHeartbeat( void )
{
    EIBNETIP_CONNECTSTATE_REQUEST           *request;             // connect request

    if( clientcon[0].channelid == 0 ) {
        // no connection to remote server
        // probably was disconnected while we slept and waited for next hearbeat interval
        return;
    }
    
    logDebug( THIS_MODULE, "Heartbeat" );

    request = allocMemory( THIS_MODULE, sizeof( EIBNETIP_CONNECTSTATE_REQUEST ), "Heartbeat req" );
    
    // prepare control & data hpai endpoints
    request->endpoint.structlength = sizeof( EIBNETIP_HPAI );        // struct_length
    request->endpoint.hostprotocol = IPV4_UDP;
    request->endpoint.ip           = clientcon[0].ipSource;
    request->endpoint.port         = htons( udp_port_control );

    // prepare connection request data
    request->channelid             = clientcon[0].channelid;
    request->reserved              = 0;
    
    // send request
    pth_mutex_acquire( &mtxClientInUse, FALSE, NULL );
    clientcon[0].statsPacketsSent++;
    statsTotalSent++;
    eibNetIpSendControl( EIBNETIP_CLIENT, &clientcon[0], &clientcon[0].hpai, CONNECTIONSTATE_REQUEST, (uint8_t *)request, sizeof( EIBNETIP_CONNECTSTATE_REQUEST ));
    pth_mutex_release( &mtxClientInUse );

    free( request );
}

/*
 * clientConnect
 * 
 * connect to remote EIBnet/IP server
 */
static int clientConnect( uint8_t type )
{
    EIBNETIP_CONNECT_REQUEST    *request;             // connect request
    char                        ip_text[BUFSIZE_IPADDR];
    int                         r;

    if( clientcon[0].channelid != 0 ) {
        logDebug( THIS_MODULE, "clientConnect() called on established connection (id=%d instead of 0)", clientcon[0].channelid );
    }
    
    eibNetClearConnection( &clientcon[0], 0 );
    setupSignalling( THIS_MODULE, 0 );

    // prepare receiver information
    setupReceiver();

    logDebug( THIS_MODULE, "Trying to establish tunneling connection (type %02x) with remote server @ %s", type, ip_addr( clientcon[0].hpai.ip, ip_text ));

    // get my ip address for targeted server
    if( (r = network_getsourceaddress( clientcon[0].hpai.ip, &clientcon[0].ipSource )) != 0 ) {
        logFatal( THIS_MODULE, msgEIBnetClientNoAddress, r );
        Shutdown();
    }
    clientcon[0].ipPort = htons( udp_port_data );
    logDebug( THIS_MODULE, "My address: %s, control port: %d, data port: %d", ip_addr( clientcon[0].ipSource, ip_text ), udp_port_control, udp_port_data );
    
    request = allocMemory( THIS_MODULE, sizeof( EIBNETIP_CONNECT_REQUEST ), "Connect request" );
    
    // prepare control & datat hpai endpoints
    request->control_endpoint.structlength = sizeof( EIBNETIP_HPAI );        // struct_length
    request->control_endpoint.hostprotocol = IPV4_UDP;
    memcpy( &request->control_endpoint.ip, &clientcon[0].ipSource, sizeof( request->control_endpoint.ip ));
    request->control_endpoint.port         = htons( udp_port_control );
    request->data_endpoint.structlength    = sizeof( EIBNETIP_HPAI );
    request->data_endpoint.hostprotocol    = IPV4_UDP;
    memcpy( &request->data_endpoint.ip, &clientcon[0].ipSource, sizeof( request->data_endpoint.ip ));
    request->data_endpoint.port            = htons( udp_port_data );

    // prepare connection request data
    request->crd.structlength              = 4;
    request->crd.connectiontypecode        = TUNNEL_CONNECTION;
    request->crd.protocolindependentdata   = type;
    request->crd.protocoldependentdata     = 0;
    config.tunnelmode = type;
    
    // send request
    pth_mutex_acquire( &mtxClientInUse, FALSE, NULL );
    clientcon[0].statsPacketsSent++;
    statsTotalSent++;
    r = eibNetIpSendControl( EIBNETIP_CLIENT, &clientcon[0], &clientcon[0].hpai, CONNECT_REQUEST, (uint8_t *)request, sizeof( EIBNETIP_CONNECT_REQUEST ));
    pth_mutex_release( &mtxClientInUse );
    
    free( request );
    
    if( r == 0 ) {
        if( clientcon[0].status == E_NO_ERROR ) {
            statsUptime = time( NULL );
            return( 0 );
        } else {
            return( -1  );
        }
    } else {
        return( -1 );
    }
}


/*
 * clientDisconnect
 * 
 * disconnect from remote EIBnet/IP server
 */
static void clientDisconnect( char *reason )
{
    EIBNETIP_HEADER                 *request;             // disconnect request
    EIBNETIP_DISCONNECT_REQUEST     *disconn;
    uint16_t                        length;
    
    if( clientcon[0].channelid == 0 ) {
        logDebug( THIS_MODULE, "Disconnecting from unestablished connection" );
        return;
    }
    
    logDebug( THIS_MODULE, "clientDisconnect( %s )", reason );
    
    // in loopback mode, don't disconnect as server has been downed already
    if( clientcon[0].loopback != loopbackOn ) {
        length = sizeof( EIBNETIP_HEADER ) + sizeof( EIBNETIP_DISCONNECT_REQUEST );
        request = allocMemory( THIS_MODULE, length, "Disconnect req" );
        
        // prepare packet
        disconn = (EIBNETIP_DISCONNECT_REQUEST *) request;
        disconn->channelid = clientcon[0].channelid;
        disconn->status    = E_NO_ERROR;
        disconn->control_endpoint.structlength = sizeof( EIBNETIP_HPAI );        // struct_length
        disconn->control_endpoint.hostprotocol = IPV4_UDP;
        disconn->control_endpoint.ip           = clientcon[0].ipSource;
        disconn->control_endpoint.port         = htons( udp_port_control );
        
        // do NOT lock the connection here
        // mutex may still be locked if we are called in case of an error
        // just "abort" the connection
        statsTotalSent++;
        // eibNetIpSendControl( EIBNETIP_CLIENT, &clientcon[0], &clientcon[0].hpai, DISCONNECT_REQUEST, (uint8_t *)request, length );
        eibNetIpSendControl( EIBNETIP_CLIENT, NULL, &clientcon[0].hpai, DISCONNECT_REQUEST, (uint8_t *)request, length );
        statsUptime = 0;
        
        free( request );
    }
    
    eibNetClearConnection( &clientcon[0], 0 );
}


/*
 * Shutdown handler
 * - disconnect from remote server
 * - close sockets
 * 
 * this is executed as thread main
 */
static void clientShutdown( void )
{
    callbacks[shutdownEIBnetClient].flag = 0;

    // kill threads so we don't initiate any new actions
    if( tid_fwdclient != 0 ) pth_abort( tid_fwdclient );    // !!! maybe should use pth_cancel and set cancellation points in forwarder
    if( tid_heartbeat != 0 ) pth_abort( tid_heartbeat );
    if( tid_recvdata != 0 ) pth_abort( tid_recvdata );

    clientDisconnect( "shutdown" );

    if( tid_recvcontrol != 0 ) pth_abort( tid_recvcontrol );

    close( sock_eibclient_control );
    close( sock_eibclient_data );

    releaseSignalling( THIS_MODULE, 0 );
    
    logInfo( THIS_MODULE, msgShutdown );
}


/*
 * Switch conncetion type
 */
void EIBnetClientSwitchConnectionType( uint8_t type )
{
    if( config.tunnelmode == type ) {
        return;
    }
    
    logDebug( THIS_MODULE, "Switching connection type: %02x --> %02x", config.tunnelmode, type );
    
    clientDisconnect( "Switching connection type" );
    clientConnect( type );
    if( type == TUNNEL_BUSMONITOR ) {
        logWarning( THIS_MODULE, msgEIBnetMonitorActive );
    }
}


/*!
 * \brief get client connection index by channel id
 * 
 * \param   channelid               channel id to search
 * 
 * \return                          index in client connection table of connection with channel id
 */
int EIBnetClientGetConnectionById( uint8_t channelid )
{
    uint8_t     connid;
    
    for( connid = 0; connid < EIBNETIP_MAXCLIENTS; connid++ ) {
        if( clientcon[connid].channelid == channelid ) {
            break;
        }
    }
    return( connid );
}


/*
 * EIBnetTunnelForward thread
 * 
 * our eibnet/ip server puts tunneling requests it receives on the client queue
 * this thread forwards them to the remote server and removes them from the queue
 * in addition, for L_DATA_REQ requests, it puts a corresponding L_DATA_IND on the server queue 
 */
void *EIBnetTunnelForward( void *arg )
{
    EIBNETIP_QUEUE                          *pQueue;
    pth_event_t                             ev_wakeup;
    sigset_t                                signal_set;
    clientmask_t                            pending;
    uint8_t                                 loop;
    time_t                                  secs;
    struct timeval                          now;
    struct timeval                          resend;
    clientmask_t                            blocked;            // connections with an unacknowledged request in this pass
    boolean                                 rewalk = FALSE;

    logDebug( THIS_MODULE, "EIBnetTunnelForward" );

    /* block signals */
    pth_sigmask( SIG_SETMASK, NULL, &signal_set);
    sigaddset( &signal_set, SIGUSR1 );
    sigaddset( &signal_set, SIGUSR2 );
    sigaddset( &signal_set, SIGINT );
    sigaddset( &signal_set, SIGPIPE );
    pth_sigmask( SIG_SETMASK, &signal_set, NULL );
    
    gettimeofday( &now, NULL );
    secs = now.tv_sec +1;
    resend.tv_sec = 0;
    resend.tv_usec = 0;
    while( true ) {
        // wait for request to be put on queue
        // secs = time( NULL ) +1;
        // (not if an acknowledgement arrived while we were walking the queue - see below)
        if( rewalk == FALSE ) {
            logDebug( THIS_MODULE, "secs=%d, resend=%d", secs, resend.tv_sec );
            ev_wakeup = pth_event( PTH_EVENT_TIME, pth_time( (secs == 0) ? resend.tv_sec : secs, (secs == 0) ? resend.tv_usec : 0  ));
            queueWait( queueModuleClient, ev_wakeup );     // no lost wake-ups (2.0.10)
            if( pth_event_status( ev_wakeup ) != PTH_STATUS_OCCURRED ) {
                logDebug( THIS_MODULE, "Entry found on forwarder queue" );
            }
            pth_event_free( ev_wakeup, PTH_FREE_ALL );
        }
        rewalk = FALSE;
        blocked = 0;
        
        gettimeofday( &now, NULL );
        pQueue = queueGetHead( THIS_MODULE, queueModuleClient );
        if( pQueue == NULL ) {
            resend.tv_sec = 0;
            resend.tv_usec = 0;
        }
        while( pQueue != NULL ) {
            logDebug( THIS_MODULE, "resend=%d.%d, now=%d.%d", resend.tv_sec, resend.tv_usec, now.tv_sec, now.tv_usec );
            if( resend.tv_sec != 0 ) {
                if( (now.tv_sec > resend.tv_sec) || ((now.tv_sec == resend.tv_sec) && now.tv_usec >= resend.tv_usec) ) {
                    // it could be time to re-send one of the requests - unless it has been acknowledged
                    // start over from start of queue to find out
                    logDebug( THIS_MODULE, "Time to check acknowledgements - starting over at head of queue" );
                    queueItemInactive( THIS_MODULE, pQueue );
                    pQueue = queueGetHead( THIS_MODULE, queueModuleClient );    // can't return NULL as at least current entry is still on queue
                    blocked = 0;
                    // determine next (closest) resend time
                    resend.tv_sec = 0;
                    resend.tv_usec = 0;
                    for( loop = 0; loop < EIBNETIP_MAXCLIENTS; loop++ ) {
                        // clear all resends which are in the past
                        // queue entries will be resent during this loop if they still are pending
                        if( (now.tv_sec > clientcon[loop].nextsend.tv_sec) ||
                            ((now.tv_sec == clientcon[loop].nextsend.tv_sec) && now.tv_usec >= clientcon[loop].nextsend.tv_usec) ) {
                            clientcon[loop].nextsend.tv_sec = 0;
                        }
                        // determine next (closest) resend time
                        if( resend.tv_sec == 0 ) {
                            resend.tv_sec = clientcon[loop].nextsend.tv_sec;
                            resend.tv_usec = clientcon[loop].nextsend.tv_usec;
                        } else if( (clientcon[loop].nextsend.tv_sec > 0) &&
                            ((resend.tv_sec > clientcon[loop].nextsend.tv_sec) ||
                             ((resend.tv_sec == clientcon[loop].nextsend.tv_sec) && (resend.tv_usec >= clientcon[loop].nextsend.tv_usec))
                            ) ) {
                            resend.tv_sec = clientcon[loop].nextsend.tv_sec;
                            resend.tv_usec = clientcon[loop].nextsend.tv_usec;
                        }
                    }
                }
            }
            logDebug( THIS_MODULE, "Queue entry %d, channels = %02x, client = %02x, eibnet = %02x",
                      pQueue->nr, pQueue->pending_channels, pQueue->pending_client, pQueue->pending_eibnet );
            // send or re-send request to selected connections
            pending = pQueue->pending_client;
            if( pending != 0 ) {
                for( loop = 0; loop < EIBNETIP_MAXCLIENTS; loop++ ) {
                    if( pending == 0 ) {
                        // no need to check more connections
                        break;
                    }
                    
                    // if there is no active connection in this slot or it loops back to our server, mark as sent
                    if( clientcon[loop].channelid == 0 || clientcon[loop].loopback == loopbackOn ) {
                        pQueue->pending_client &= ~(1 << loop);
                        // logDebug( THIS_MODULE, "Do not send to connection %d", clientcon[loop].connectionid );
                    } else if( pending & 0x01 ) {
                        // send request
                        // mark for resend after 5 seconds if not acknowledged
                        // keep the order of requests: never send a request while an older one is still
                        // unacknowledged (the acknowledgement may arrive while we walk the queue)
                        if( blocked & ((clientmask_t)1 << loop) ) {
                            // older request outstanding - wait
                        } else if( clientcon[loop].nextsend.tv_sec != 0 ) {
                            blocked |= ((clientmask_t)1 << loop);
                        } else {
                            // only forward requests not marked for later resending
                            if( clientcon[loop].counter >= MAX_RESENDS ) {
                                // give up after 3 retries,
                                // mark request as done for this connection,
                                // and clear connection
                                pQueue->pending_client &= ~(1 << loop);
                                eibNetClearConnection( &clientcon[loop], 0 );
                                logDebug( THIS_MODULE, "Connection %d timed out - cleared", clientcon[loop].connectionid );
                            } else {
                                // send request
                                // upon receiving the corresponding ack, eibNetIpServer() will clear pending flag of queue entry
                                logDebug( THIS_MODULE, "%sSend request %d to connection %d (%d)",
                                          (clientcon[loop].counter == 0) ? "" : "Re-", pQueue->nr, clientcon[loop].connectionid, clientcon[loop].counter );
                                eibNetDistribute( THIS_MODULE, pQueue, loop );
                                clientcon[loop].nextsend.tv_sec = now.tv_sec + ACKNOWLEDGEMENT_TIMEOUT;
                                clientcon[loop].nextsend.tv_usec = now.tv_usec;
                                if( resend.tv_sec == 0 ) {
                                    // if it is not 0, it must be less than (or equal to) this
                                    resend.tv_sec = clientcon[loop].nextsend.tv_sec;
                                    resend.tv_usec = clientcon[loop].nextsend.tv_usec;
                                }
                                logDebug( THIS_MODULE, "Setting resend=%d.%03d", resend.tv_sec, resend.tv_usec );
                                clientcon[loop].counter++;
                                blocked |= ((clientmask_t)1 << loop);
                            }
                        }
                    }
                    pending >>= 1;
                }
            }
            
            // mark server connections as done
            if( pQueue->pending_client == 0 ) {
                pQueue = queueMarkDone( THIS_MODULE, pQueue, queueModuleClient );
            } else {
                pQueue = queueGetNext( THIS_MODULE, pQueue, queueModuleClient );
            }
            pth_yield( NULL );
            gettimeofday( &now, NULL );
        }
        
        // an acknowledgement received while we walked the queue frees the connection for its next request
        // (its notification may have been lost because we were not waiting): walk again right away
        for( loop = 0; loop < EIBNETIP_MAXCLIENTS; loop++ ) {
            if( (blocked & ((clientmask_t)1 << loop)) && clientcon[loop].channelid != 0 && clientcon[loop].nextsend.tv_sec == 0 ) {
                rewalk = TRUE;
                break;
            }
        }
        
        // find out when we need to wake up at the latest to resend a request
        // hopefully, that won't be necessary as the acknowledgement has been received by then
        // but you never know
        if( resend.tv_sec == 0 ) {
            secs = now.tv_sec + 15;
        } else {
            secs = 0;
        }
        logDebug( THIS_MODULE, "Next wake-up call @ %d.%d", (secs == 0) ? resend.tv_sec : secs, (secs == 0) ? resend.tv_usec : 0 );
    }
        
    return( NULL );     // will never get here, but required to make compiler happy
}


/*
 * EIBnetClientReceiverData thread
 * 
 * listen on data connection UDP port and handle incoming requests
 */
void *EIBnetClientReceiverData( void *arg )
{
    sigset_t                signal_set;
    struct sockaddr_in      server;
    int                     addrlen;
    ssize_t                 bytes_read;
    int                     len;
    unsigned char           *buf = NULL;
    char                    *dump;
    char                    ip_text[BUFSIZE_IPADDR];
    
    logDebug( THIS_MODULE, "EIBnetClientReceiverData" );

    /* block signals */
    pth_sigmask( SIG_SETMASK, NULL, &signal_set);
    sigaddset( &signal_set, SIGUSR1 );
    sigaddset( &signal_set, SIGUSR2 );
    sigaddset( &signal_set, SIGINT );
    sigaddset( &signal_set, SIGPIPE );
    pth_sigmask( SIG_SETMASK, &signal_set, NULL );
    
    addrlen = sizeof( server );

    while( true ) {
        // the request buffer - will be freed by eibServerForward
        if( buf == NULL ) {
            buf = allocMemory( THIS_MODULE, EIBNETIP_FRAME_SIZE, "Request Data" );                     // too big ??? !!!
        }
        bzero( (void *)&server, sizeof( server ));

        while( true ) {
            pth_yield( NULL );
            bytes_read = pth_recvfrom( sock_eibclient_data, (void*)buf, EIBNETIP_FRAME_SIZE, 0, (struct sockaddr*)&server, (socklen_t *)&addrlen );
            if( bytes_read == -1 ) {
                // error condition on socket
                logDebug( THIS_MODULE, "Error reading data from gateway - ignoring: %d - %s", errno, strerror( errno ));
                break;
            }
            logDebug( THIS_MODULE, "Got %d bytes on data connection", bytes_read );
            if( bytes_read >= EIBNETIP_FRAME_SIZE ) {
                logDebug( THIS_MODULE, "Maximum frame size matched or exceeded (%d bytes)", bytes_read );
            }
            if( bytes_read > 0 ) {
                break;
            }
        }
        if( bytes_read == -1 ) {
            // error condition on socket
            continue;
        }
        len = (int)bytes_read;
        
        dump = hexdump( EIBNETIP_CLIENT, buf, len );
        logTraceClient( EIBNETIP_CLIENT, msgFrameReceived, ip_addr( server.sin_addr.s_addr, ip_text ), ntohs( server.sin_port ), dump );
        free( dump );
        
        clientcon[0].statsPacketsReceived++;
        statsTotalReceived++;
        if( len >= 0 ) {
            if( EIBnetIPProtocolHandler( EIBNETIP_CLIENT, buf, len, secAddrTypeAllow ) > 0 ) {
                // request has not finished completely
                // allocate new buffer
                // old one will/must be freed by other code (e.g. eibTunnelForward)
                buf = NULL;
            }
        }
    }
    
    return( NULL );     // will never get here, but required to make compiler happy
}

/*
 * EIBnetClientReceiverControl thread
 * 
 * listen on control connection UDP port and handle incoming requests
 */
void *EIBnetClientReceiverControl( void *arg )
{
    sigset_t                signal_set;
    struct sockaddr_in      server;
    int                     addrlen;
    ssize_t                 bytes_read;
    int                     len;
    unsigned char           *buf = NULL;
    char                    *dump;
    char                    ip_text[BUFSIZE_IPADDR];
    
    logDebug( THIS_MODULE, "EIBnetClientReceiverControl" );

    /* block signals */
    pth_sigmask( SIG_SETMASK, NULL, &signal_set);
    sigaddset( &signal_set, SIGUSR1 );
    sigaddset( &signal_set, SIGUSR2 );
    sigaddset( &signal_set, SIGINT );
    sigaddset( &signal_set, SIGPIPE );
    pth_sigmask( SIG_SETMASK, &signal_set, NULL );
    
    addrlen = sizeof( server );

    while( true ) {
        // the request buffer - will be freed by eibServerForward
        if( buf == NULL ) {
            buf = allocMemory( THIS_MODULE, EIBNETIP_FRAME_SIZE, "Request Control" );                     // too big ??? !!!
        }
        bzero( (void *)&server, sizeof( server ));

        while( true ) {
            pth_yield( NULL );
            bytes_read = pth_recvfrom( sock_eibclient_control, (void*)buf, EIBNETIP_FRAME_SIZE, 0, (struct sockaddr*)&server, (socklen_t *)&addrlen );
            if( bytes_read == -1 ) {
                // error condition on socket
                logDebug( THIS_MODULE, "Error reading control data from gateway - ignoring: %d - %s", errno, strerror( errno ));
                break;
            }
            logDebug( THIS_MODULE, "Got %d bytes on control connection", bytes_read );
            if( bytes_read >= EIBNETIP_FRAME_SIZE ) {
                logDebug( THIS_MODULE, "Maximum frame size matched or exceeded (%d bytes)", bytes_read );
            }
            if( bytes_read > 0 ) {
                break;
            }
        }
        if( bytes_read == -1 ) {
            // error condition on socket
            continue;
        }
        len = (int)bytes_read;
        
        dump = hexdump( EIBNETIP_CLIENT, buf, len );
        logTraceClient( EIBNETIP_CLIENT, msgFrameReceived, ip_addr( server.sin_addr.s_addr, ip_text ), ntohs( server.sin_port ), dump );
        free( dump );
        
        clientcon[0].statsPacketsReceived++;
        statsTotalReceived++;
        if( len >= 0 ) {
            if( EIBnetIPProtocolHandler( EIBNETIP_CLIENT, buf, len, secAddrTypeAllow ) > 0 ) {
                // request has not finished completely
                // allocate new buffer
                // old one will/must be freed by other code (e.g. eibTunnelForward)
                buf = NULL;
            }
        }
    }
    
    return( NULL );     // will never get here, but required to make PPC compiler happy
}


/*
 * EIBnetClient thread
 * 
 * create an EIBnet/IP tunneling session
 * start receiver thread
 * implement heartbeat
 *      the tunneling session needs to be kept alive by sending a ConnectionStatus request
 *      at least every 60 seconds
 *      if two hearbeats are missed in a row, consider server down/unreachable and mark connection closed
 */
void *EIBnetClient( void *arg )
{
    pth_attr_t              thread_attr;
    pth_event_t             ev_heartbeat;
    pth_time_t              nap_time;
    time_t                  secs;
    sigset_t                signal_set;
    struct sockaddr_in      addr_control, addr_data;
    long                    retry_wait;
    int                     retry;
    int                     result;

    logInfo( THIS_MODULE, msgStartupEIBClient );

    /* block signals */
    pth_sigmask( SIG_SETMASK, NULL, &signal_set);
    sigaddset( &signal_set, SIGUSR1 );
    sigaddset( &signal_set, SIGUSR2 );
    sigaddset( &signal_set, SIGINT );
    sigaddset( &signal_set, SIGPIPE );
    pth_sigmask( SIG_SETMASK, &signal_set, NULL );
    
    pth_mutex_init( &mtxClientState );
    pth_cond_init( &condClientState );
    
    // initialise client connection data
    clientInitConnectionData();
    
    // open sockets for EIBnet/IP tunneling connection
    sock_eibclient_control = openSocket( &addr_control, 0 );
    udp_port_control = ntohs( addr_control.sin_port );
    sock_eibclient_data = openSocket( &addr_data, 0 );
    udp_port_data = ntohs( addr_data.sin_port );
    if( sock_eibclient_control < 0 || sock_eibclient_data < 0 ) {
        logFatal( THIS_MODULE, msgEIBnetSocket );
        Shutdown();
    }

    /*
     * register shutdown callback handler to clean up
     */
    tid_heartbeat = pth_self();
    callbacks[shutdownEIBnetClient].func = clientShutdown;
    callbacks[shutdownEIBnetClient].flag = 1;

    /*
     * setup thread attributes
     */
    thread_attr = pth_attr_new();
    pth_attr_set( thread_attr, PTH_ATTR_JOINABLE, FALSE );
    pth_mutex_init( &mtxClientInUse );
    
    /*
     * start receiver and forwarder threads
     */
    pth_attr_set( thread_attr, PTH_ATTR_NAME, "EIBnetClientReceiverControl" );
    if( (tid_recvcontrol = pth_spawn( thread_attr, EIBnetClientReceiverControl, NULL )) == NULL ) {
        logFatal( THIS_MODULE, msgInitThread );
        Shutdown();
    }
    pth_attr_set( thread_attr, PTH_ATTR_NAME, "EIBnetClientReceiverData" );
    if( (tid_recvdata = pth_spawn( thread_attr, EIBnetClientReceiverData, NULL )) == NULL ) {
        logFatal( THIS_MODULE, msgInitThread );
        Shutdown();
    }
    pth_attr_set( thread_attr, PTH_ATTR_NAME, "EIBnetClientForward" );
    if( (tid_fwdclient = pth_spawn( thread_attr, EIBnetTunnelForward, NULL )) == NULL ) {
        logFatal( THIS_MODULE, msgInitThread );
        Shutdown();
    }
    pth_attr_destroy( thread_attr );
    
    // establish connection to server
    while( true ) {
        // wait until connection is enabled
        // (it is by default but can be suspended using the management interface)
        while( clientConnectionActive == FALSE ) {
            pth_mutex_acquire( &mtxClientState, FALSE, NULL );
            pth_cond_await( &condClientState, &mtxClientState, NULL );
            pth_mutex_release( &mtxClientState );
            logVerbose( THIS_MODULE, msgEIBnetClientActive );
        }
        retry_wait = 10;
        retry = 0;
        while( clientcon[0].channelid == 0 ) {
            if( clientConnectionActive == FALSE ) {
                break;
            }
            // channelid will be >0 if connection is established to remote server
            // set by EIBnetClientReceiverControl()
            result = clientConnect( TUNNEL_LINKLAYER );
            if( result == 0 ) {
                // connection established
                pth_yield( NULL );
                continue;
            }
            
            /*
             * retry if unsuccessfull
             * clientConnect retries 3 times every 5 seconds
             * we retry every 10 seconds for 6 times
             * after 18 unsuccessfull tries (150 seconds) lengthen our interval to 1 minute
             */
            nap_time = pth_time( retry_wait, 0 );       // $$$ check this, shouldn't retry_time be added to time()
            pth_nap( nap_time );
            if( ++retry > 5 ) retry_wait = 60;
        }
        
        /*
         * heartbeat
         */
        while( clientcon[0].channelid != 0 ) {
            /*
             * wait until next heartbeat needs to be sent
             * in the meantime we should receive the acknowledgement (by EIBnetClientReceiverControl)
             * if not, consider connection broken and close it
             * this thread will then automatically try to re-establish it
             * this thread is also woken up if client connection is suspended
             */
            secs = time( NULL ) + HEARTBEAT_INTERVAL;
            ev_heartbeat = pth_event( PTH_EVENT_TIME, pth_time( secs, 0 ));
            pth_mutex_acquire( &mtxClientState, FALSE, NULL );
            pth_cond_await( &condClientState, &mtxClientState, ev_heartbeat );
            pth_mutex_release( &mtxClientState );
            pth_event_free( ev_heartbeat, PTH_FREE_ALL );
            if( clientConnectionActive == FALSE ) {
                logVerbose( THIS_MODULE, msgEIBnetClientSuspend );
                clientDisconnect( "client deactivated" );
                break;
            }
            
            // pth_nap( pth_timeout( HEARTBEAT_INTERVAL, 0 ));
            if( clientcon[0].counter > 0 ) {
                statsHeartbeatsMissed++;
            }
            if( ++clientcon[0].counter > 2 ) {
                logCritical( THIS_MODULE, msgEIBnetClientHeartbeat );
                clientDisconnect( "missed heartbeat" );
                break;
            }
            clientHeartbeat();
        }
        pth_yield( NULL );
    }
    
    return( NULL );     // will never get here, but required to make PPC compiler happy
}
