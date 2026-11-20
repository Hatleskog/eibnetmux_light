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


#define _GNU_SOURCE
#include <stdio.h>
#include <features.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <time.h>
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
static int clientHeartbeat( void )
{
    EIBNETIP_CONNECTSTATE_REQUEST           request;
    int                                     rc;

    logDebug( THIS_MODULE, "Heartbeat" );

    request.endpoint.structlength = sizeof( EIBNETIP_HPAI );
    request.endpoint.hostprotocol = IPV4_UDP;
    request.endpoint.ip           = clientcon[0].ipSource;
    request.endpoint.port         = htons( udp_port_control );
    request.channelid             = clientcon[0].channelid;
    request.reserved              = 0;

    // -1: no CONNECTIONSTATE_RESPONSE after 3 attempts (1.1.0: used to close the tunnel at once)
    pth_mutex_acquire( &mtxClientInUse );
    rc = eibNetIpSendControl( EIBNETIP_CLIENT, &clientcon[0], &clientcon[0].hpai, CONNECTIONSTATE_REQUEST, (uint8_t *)&request, sizeof( request ));
    pth_mutex_release( &mtxClientInUse );
    return( rc );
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
        // e.g. no route yet at boot: an ordinary connect failure, retried by the caller (1.0.1; before: exit)
        logError( THIS_MODULE, msgEIBnetClientNoAddress, r );
        return( -1 );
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
    pth_mutex_acquire( &mtxClientInUse );
    r = eibNetIpSendControl( EIBNETIP_CLIENT, &clientcon[0], &clientcon[0].hpai, CONNECT_REQUEST, (uint8_t *)request, sizeof( EIBNETIP_CONNECT_REQUEST ));
    pth_mutex_release( &mtxClientInUse );
    
    free( request );
    
    if( r == 0 ) {
        if( clientcon[0].status == E_NO_ERROR ) {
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
    char                            ip_text[BUFSIZE_IPADDR];
    
    if( clientcon[0].channelid == 0 ) {
        logDebug( THIS_MODULE, "Disconnecting from unestablished connection" );
        return;
    }
    
    logNotice( THIS_MODULE, msgEIBnetTunnelClosed, ip_addr( clientcon[0].hpai.ip, ip_text ), reason );     // 1.1.0
    
    // in loopback mode, don't disconnect as server has been downed already
    if( clientcon[0].loopback != loopbackOn ) {
        length = sizeof( EIBNETIP_DISCONNECT_REQUEST );        // eibNetIpSendControl() adds the header
        request = allocMemory( THIS_MODULE, length, "Disconnect req" );
        
        // prepare packet
        disconn = (EIBNETIP_DISCONNECT_REQUEST *) request;
        disconn->channelid = clientcon[0].channelid;
        disconn->status    = E_NO_ERROR;
        disconn->control_endpoint.structlength = sizeof( EIBNETIP_HPAI );        // struct_length
        disconn->control_endpoint.hostprotocol = IPV4_UDP;
        disconn->control_endpoint.ip           = clientcon[0].ipSource;
        disconn->control_endpoint.port         = htons( udp_port_control );
        
        // not waiting for the response: the mutex may still be held if we are called in case of an error
        eibNetIpSendControl( EIBNETIP_CLIENT, NULL, &clientcon[0].hpai, DISCONNECT_REQUEST, (uint8_t *)request, length );
        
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
    if( tid_fwdclient != 0 ) pth_abort( tid_fwdclient );
    if( tid_heartbeat != 0 ) pth_abort( tid_heartbeat );
    if( tid_recvdata != 0 ) pth_abort( tid_recvdata );

    clientDisconnect( "shutdown" );

    if( tid_recvcontrol != 0 ) pth_abort( tid_recvcontrol );

    close( sock_eibclient_control );
    close( sock_eibclient_data );
    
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
    
    clientDisconnect( "switching connection type" );
    clientConnect( type );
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
    clientmask_t                            pending;
    uint8_t                                 loop;
    time_t                                  secs;
    struct timeval                          now;
    struct timeval                          resend;
    clientmask_t                            blocked;            // connections with an unacknowledged request in this pass
    boolean                                 rewalk = FALSE;

    logDebug( THIS_MODULE, "EIBnetTunnelForward" );

    gettimeofday( &now, NULL );
    secs = now.tv_sec +1;
    resend.tv_sec = 0;
    resend.tv_usec = 0;
    while( true ) {
        // wait for request to be put on queue
        // (not if an acknowledgement arrived while we were walking the queue - see below)
        if( rewalk == FALSE ) {
            logDebug( THIS_MODULE, "secs=%ld, resend=%ld", (long) secs, (long) resend.tv_sec );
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
            logDebug( THIS_MODULE, "resend=%ld.%06ld, now=%ld.%06ld", (long) resend.tv_sec, (long) resend.tv_usec, (long) now.tv_sec, (long) now.tv_usec );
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
                        pQueue->pending_client &= ~((clientmask_t)1 << loop);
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
                                // tell the KNX IP interface (DISCONNECT_REQUEST), so it does not keep the tunnel (1.0.1)
                                pQueue->pending_client &= ~((clientmask_t)1 << loop);
                                logWarning( THIS_MODULE, msgEIBnetNoAck, "tunnel", clientcon[loop].channelid );
                                clientDisconnect( "no acknowledgement" );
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
                                logDebug( THIS_MODULE, "Setting resend=%ld.%06ld", (long) resend.tv_sec, (long) resend.tv_usec );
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
        logDebug( THIS_MODULE, "Next wake-up call @ %ld.%06ld", (long) ((secs == 0) ? resend.tv_sec : secs), (long) ((secs == 0) ? resend.tv_usec : 0) );
    }
        
    return( NULL );     // will never get here, but required to make compiler happy
}


/*
 * EIBnetClientReceiver thread (one for the control and one for the data socket; arg: the socket)
 *
 * only packets from the KNX IP interface are handled (1.1.0: any LAN host could inject frames
 * into the tunnel ports or close the tunnel)
 */
static void *EIBnetClientReceiver( void *arg )
{
    int                     sock = *(int *)arg;
    struct sockaddr_in      server;
    socklen_t               addrlen;
    ssize_t                 bytes_read;
    unsigned char           *buf = NULL;
    char                    *dump;
    char                    ip_text[BUFSIZE_IPADDR];

    while( true ) {
        // the request buffer - may be kept by the protocol handler (queued for the forwarder)
        if( buf == NULL ) {
            buf = allocMemory( THIS_MODULE, EIBNETIP_FRAME_SIZE, "Request" );
        }
        addrlen = sizeof( server );
        bzero( (void *)&server, sizeof( server ));
        bytes_read = pth_recvfrom( sock, (void*)buf, EIBNETIP_FRAME_SIZE, 0, (struct sockaddr*)&server, &addrlen );
        if( bytes_read <= 0 ) {
            if( bytes_read < 0 ) {
                logDebug( THIS_MODULE, "Error reading from gateway - ignoring: %d - %s", errno, strerror( errno ));
            }
            continue;
        }
        if( server.sin_addr.s_addr != clientcon[0].hpai.ip ) {
            logDebug( THIS_MODULE, "Packet from %s:%d is not from the KNX IP interface - discarded", ip_addr( server.sin_addr.s_addr, ip_text ), ntohs( server.sin_port ));
            continue;
        }
        if( logGetLevel() & zlogLevelTrace ) {
            dump = hexdump( EIBNETIP_CLIENT, buf, (int)bytes_read );
            logTraceClient( EIBNETIP_CLIENT, msgFrameReceived, ip_addr( server.sin_addr.s_addr, ip_text ), ntohs( server.sin_port ), dump );
            free( dump );
        }
        if( EIBnetIPProtocolHandler( EIBNETIP_CLIENT, buf, (int)bytes_read ) > 0 ) {
            buf = NULL;         // buffer kept (e.g. queued for the forwarder), allocate a new one
        }
    }

    return( NULL );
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
    struct sockaddr_in      addr_control, addr_data;
    long                    retry_wait;
    int                     retry;
    int                     result;

    logInfo( THIS_MODULE, msgStartupEIBClient );

    // initialise client connection data
    clientInitConnectionData();
    
    // open sockets for EIBnet/IP tunneling connection
    sock_eibclient_control = openSocket( &addr_control, 0 );
    udp_port_control = ntohs( addr_control.sin_port );
    sock_eibclient_data = openSocket( &addr_data, 0 );
    udp_port_data = ntohs( addr_data.sin_port );
    if( sock_eibclient_control < 0 || sock_eibclient_data < 0 ) {
        logFatal( THIS_MODULE, msgEIBnetSocket, errno );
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
    pth_mutex_init( &mtxClientInUse );
    
    /*
     * start receiver and forwarder threads
     */
    pth_attr_set( thread_attr, PTH_ATTR_NAME, "EIBnetClientReceiverControl" );
    if( (tid_recvcontrol = pth_spawn( thread_attr, EIBnetClientReceiver, &sock_eibclient_control )) == NULL ) {
        logFatal( THIS_MODULE, msgInitThread, "EIBnetClientReceiverControl" );
        Shutdown();
    }
    pth_attr_set( thread_attr, PTH_ATTR_NAME, "EIBnetClientReceiverData" );
    if( (tid_recvdata = pth_spawn( thread_attr, EIBnetClientReceiver, &sock_eibclient_data )) == NULL ) {
        logFatal( THIS_MODULE, msgInitThread, "EIBnetClientReceiverData" );
        Shutdown();
    }
    pth_attr_set( thread_attr, PTH_ATTR_NAME, "EIBnetClientForward" );
    if( (tid_fwdclient = pth_spawn( thread_attr, EIBnetTunnelForward, NULL )) == NULL ) {
        logFatal( THIS_MODULE, msgInitThread, "EIBnetClientForward" );
        Shutdown();
    }
    pth_attr_destroy( thread_attr );
    
    // establish connection to server
    while( true ) {
        retry_wait = 10;
        retry = 0;
        while( clientcon[0].channelid == 0 ) {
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
            pth_nap( pth_time( retry_wait, 0 ));        // pth_nap takes an interval
            if( ++retry > 5 ) retry_wait = 60;
        }
        
        /*
         * heartbeat every 60 s (1.1.0):
         * - no CONNECTIONSTATE_RESPONSE after 3 attempts (3 x 5 s): close the tunnel at once (at most ~75 s
         *   after the interface stopped answering; before: ~3.4 min)
         * - the tunnel is checked every second, so after a DISCONNECT_REQUEST from the interface, an error
         *   status in a heartbeat response or a forwarder give-up the reconnect starts within ~1 s
         */
        while( clientcon[0].channelid != 0 ) {
            for( result = 0; result < HEARTBEAT_INTERVAL && clientcon[0].channelid != 0; result++ ) {
                pth_nap( pth_time( 1, 0 ));
            }
            if( clientcon[0].channelid != 0 && clientHeartbeat() != 0 && clientcon[0].channelid != 0 ) {
                clientDisconnect( "no heartbeat response" );
            }
        }
        pth_yield( NULL );
    }
    
    return( NULL );     // will never get here, but required to make PPC compiler happy
}
