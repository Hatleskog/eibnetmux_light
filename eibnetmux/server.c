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
 *   EIBnetServer    receive requests and tunneling responses from EIBnet/IP clients
 *   TunnelForward   forward tunneling requests received by client side's Receiver
 */

#ifdef HAVE_CONFIG_H
#include "config.h"
#endif

#define _GNU_SOURCE
#include <stdio.h>
#include <features.h>
#include <string.h>
#include <stdlib.h>
#include <unistd.h>
#include <time.h>
#include <signal.h>
#include <sys/ioctl.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <net/if.h>
#include <errno.h>

#include "include/pthcompat.h"

#include "eibnetmux.h"
#include "include/log.h"
#include "include/eibnetip_private.h"

#define  THIS_MODULE    logModuleEIBnetServer

/*
 * Globals
 */
int                      sock_eibserver = 0;                        // udp socket receiving eibnet/ip packets
EIBNETIP_CONNECTION      eibcon[EIBNETIP_MAXCONNECTIONS +1];        // saves all active connections
                                                                    //   0:   unused (was: eibnet/ip client connecting to remote server)
                                                                    //   1-x: eibnet/ip server
int                      eibnetNATRequest = 0;                      // current datagram used NAT mode (route-back HPAI)
uint32_t                 eibnetSrcIp = 0;                           // UDP source address of the current datagram (network order)
uint16_t                 eibnetSrcPort = 0;                         // UDP source port of the current datagram (network order)


/*
 * Local variables
 */
static pth_t            tid_receiver = 0;
static pth_t            tid_fwdserver = 0;
static uint32_t         statsTotalSent = 0;                     // statistics
static uint32_t         statsTotalReceived = 0;


/*
 * Shutdown handler
 * - disconnect from remote server
 * - close sockets
 * 
 * this is executed as thread main
 */
static void serverShutdown( void )
{
    struct ip_mreqn                 mcfg;
    EIBNETIP_HEADER                 *request;               // disconnect request
    EIBNETIP_DISCONNECT_REQUEST     *disconn;
    uint16_t                        length;
    int                             loop;

    callbacks[shutdownEIBnetServer].flag = 0;
    
    // kill threads so we don't initiate any new actions
    if( tid_fwdserver != 0 ) pth_abort( tid_fwdserver );    // !!! maybe should use pth_cancel and set cancellation points in forwarder
    if( tid_receiver != 0 ) pth_abort( tid_receiver );

    length = sizeof( EIBNETIP_HEADER ) + sizeof( EIBNETIP_DISCONNECT_REQUEST );
    request = allocMemory( THIS_MODULE, length, "Disconnect request" );

    // prepare packet
    disconn = (EIBNETIP_DISCONNECT_REQUEST *) request;
    disconn->status = E_NO_ERROR;
    disconn->control_endpoint.structlength = sizeof( EIBNETIP_HPAI );        // struct_length
    disconn->control_endpoint.hostprotocol = IPV4_UDP;
    disconn->control_endpoint.port         = htons( config.eib_port );

    for( loop = 1; loop <= EIBNETIP_MAXCONNECTIONS; loop++ ) {
        if( eibcon[loop].channelid > 0 ) {
            logDebug( THIS_MODULE, "Close connection %d", eibcon[loop].connectionid );
            disconn->channelid = eibcon[loop].channelid;
            disconn->control_endpoint.ip = eibcon[loop].ipSource;
            statsTotalSent++;
            (void) eibNetIpSendControl( EIBNETIP_SERVER, NULL, &eibcon[loop].hpai, DISCONNECT_REQUEST, (uint8_t *)request, length );
            eibNetClearConnection( &eibcon[loop], 0 );
        }
    }
    free( request );
    if( sock_eibserver > 0 ) {
        mcfg.imr_multiaddr.s_addr = inet_addr( EIBNETIP_MULTICAST_ADDRESS );
        mcfg.imr_address.s_addr = htonl( INADDR_ANY );
        mcfg.imr_ifindex = 0;
        setsockopt( sock_eibserver, IPPROTO_IP, IP_DROP_MEMBERSHIP, &mcfg, sizeof( mcfg ));
        close( sock_eibserver );
    }
    logInfo( THIS_MODULE, msgShutdown );
}


/*
 * EIBnetServerSecurityReload (2.0.12)
 *
 * called by the main thread after new security rules were installed (SIGHUP/SIGUSR1):
 * tunnelling and device management connections whose client (UDP source of its CONNECT_REQUEST) the new
 * [eibnetip] rules (with maxauth) deny, and device management connections that no longer have 'allow',
 * get a DISCONNECT_REQUEST and are closed; the rights of the others follow the new rules from their next
 * frame on (they are checked for every datagram)
 */
void EIBnetServerSecurityReload( void )
{
    EIBNETIP_DISCONNECT_REQUEST     disconn;
    eSecAddrType                    secType;
    int                             loop;
    int                             rule;
    char                            ip_text[BUFSIZE_IPADDR];
    
    if( !(config.servers & SERVER_EIBNET) ) {
        return;
    }
    for( loop = 1; loop <= EIBNETIP_MAXCONNECTIONS; loop++ ) {
        if( eibcon[loop].channelid == 0 || eibcon[loop].loopback == loopbackOn || eibcon[loop].connectSrcIp == 0 ) {
            continue;
        }
        secType = securityCheck( config.secEIBnetip, eibcon[loop].connectSrcIp, &rule );
        if( secType > config.maxAuthEIBnet ) {
            secType = config.maxAuthEIBnet;
        }
        if( secType == secAddrTypeDeny ) {
            logInfo( THIS_MODULE, msgSecurityClosed, eibcon[loop].connectionid, ip_addr( eibcon[loop].connectSrcIp, ip_text ));
        } else if( eibcon[loop].connectiontype == DEVICE_MGMT_CONNECTION && secType != secAddrTypeAllow ) {
            logInfo( THIS_MODULE, msgSecurityDevMgmtClosed, eibcon[loop].connectionid, ip_addr( eibcon[loop].connectSrcIp, ip_text ));
        } else {
            continue;
        }
        memset( &disconn, 0, sizeof( disconn ));
        disconn.channelid = eibcon[loop].channelid;
        disconn.status = E_NO_ERROR;
        disconn.control_endpoint.structlength = sizeof( EIBNETIP_HPAI );
        disconn.control_endpoint.hostprotocol = IPV4_UDP;
        disconn.control_endpoint.ip           = eibcon[loop].ipSource;
        disconn.control_endpoint.port         = htons( config.eib_port );
        statsTotalSent++;
        (void) eibNetIpSendControl( EIBNETIP_SERVER, NULL,
                                    (eibcon[loop].hpaiControl.ip != 0) ? &eibcon[loop].hpaiControl : &eibcon[loop].hpai,
                                    DISCONNECT_REQUEST, (uint8_t *)&disconn, sizeof( disconn ));
        eibNetClearConnection( &eibcon[loop], 0 );
    }
}


/*
 * eibServerForward thread
 * 
 * our eibnet/ip client puts tunneling requests it receives from the remote server on the server queue
 * this thread forwards them to all the connected clients
 *   wait for request to be put on queue
 *   for a new request, send it to all connected clients
 *   otherwise, resend every 5 seconds to those clients from which we didn't yet receive the acknowledgement
 *   after 3 sends, remove request from queue and mark client connections as down
 * acknowledgements are received by thread EIBnetServer()
 * communication between the two threads is based on 'pending' flags and connection status
 */
void *EIBnetServerForward( void *arg )
{
    EIBNETIP_QUEUE          *pQueue;
    pth_event_t             ev_wakeup;
    sigset_t                signal_set;
    uint8_t                 loop;
    connmask_t              pending;
    time_t                  secs;
    struct timeval          now;
    struct timeval          resend;
    connmask_t              blocked;            // connections with an unacknowledged request in this pass
    boolean                 rewalk = FALSE;

    logDebug( THIS_MODULE, "Forwarder thread started" );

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
        // (not if an acknowledgement arrived while we were walking the queue - see below)
        if( rewalk == FALSE ) {
            ev_wakeup = pth_event( PTH_EVENT_TIME, pth_time( (secs == 0) ? resend.tv_sec : secs, (secs == 0) ? resend.tv_usec : 0 ));
            queueWait( queueModuleServer, ev_wakeup );     // own condition, no lost wake-ups (2.0.10)
            logDebug( THIS_MODULE, "Wake-up call %d", time( NULL ));
            if( pth_event_status( ev_wakeup ) != PTH_STATUS_OCCURRED ) {
                // logDebug( THIS_MODULE, "Entry found on forwarder queue" );
            }
            pth_event_free( ev_wakeup, PTH_FREE_ALL );
        }
        rewalk = FALSE;
        blocked = 0;
        
        // handle all pending requests
        // we could theoretically apply more intelligence here and only touch those requests
        // which effectively need to be handled
        // however, as most requests are sent only once and then removed from the queue
        // it's not really necessary
        gettimeofday( &now, NULL );
        pQueue = queueGetHead( THIS_MODULE, queueModuleServer );
        if( pQueue == NULL ) {
            resend.tv_sec = 0;
            resend.tv_usec = 0;
        }
        while( pQueue != NULL ) {
            if( resend.tv_sec != 0 ) {
                if( (now.tv_sec > resend.tv_sec) || ((now.tv_sec == resend.tv_sec) && now.tv_usec >= resend.tv_usec) ) {
                    // it could be time to re-send one of the requests - unless it has been acknowledged
                    // start over from start of queue to find out
                    logDebug( THIS_MODULE, "Time to check acknowledgements - starting over at head of queue" );
                    queueItemInactive( THIS_MODULE, pQueue );
                    pQueue = queueGetHead( THIS_MODULE, queueModuleServer );    // can't return NULL as at least current entry is still on queue
                    blocked = 0;
                    // determine next (closest) resend time
                    resend.tv_sec = 0;
                    resend.tv_usec = 0;
                    for( loop = 1; loop <= EIBNETIP_MAXCONNECTIONS; loop++ ) {
                        // clear all resends which are in the past
                        // queue entries will be resent during this loop if they still are pending
                        if( (now.tv_sec > eibcon[loop].nextsend.tv_sec) ||
                            ((now.tv_sec == eibcon[loop].nextsend.tv_sec) && now.tv_usec >= eibcon[loop].nextsend.tv_usec) ) {
                            eibcon[loop].nextsend.tv_sec = 0;
                        }
                        // determine next (closest) resend time
                        if( resend.tv_sec == 0 ) {
                            resend.tv_sec = eibcon[loop].nextsend.tv_sec;
                            resend.tv_usec = eibcon[loop].nextsend.tv_usec;
                        } else if( (eibcon[loop].nextsend.tv_sec > 0) &&
                            ((resend.tv_sec > eibcon[loop].nextsend.tv_sec) ||
                             ((resend.tv_sec == eibcon[loop].nextsend.tv_sec) && (resend.tv_usec >= eibcon[loop].nextsend.tv_usec))
                            ) ) {
                            resend.tv_sec = eibcon[loop].nextsend.tv_sec;
                            resend.tv_usec = eibcon[loop].nextsend.tv_usec;
                        }
                    }
                }
            }
            logDebug( THIS_MODULE, "Queue entry %d, channels = %02x, client = %02x, eibnet = %02x",
                      pQueue->nr, pQueue->pending_channels, pQueue->pending_client, pQueue->pending_eibnet );
            // send or re-send request to selected connections
            pending = pQueue->pending_eibnet;
            if( pending != 0 ) {
                for( loop = 1; loop <= EIBNETIP_MAXCONNECTIONS; loop++ ) {
                    pending >>= 1;
                    if( pending == 0 ) {
                        // no need to check more connections
                        break;
                    }
                    
                    // if there is no active connection in this slot or it loops back to our client, mark as sent
                    // device management connections (CRI 02 03) never get TUNNELLING_REQUESTs (KNX 03.08.03); their
                    // outbound sequence counter belongs to DEVICE_CONFIGURATION_REQUESTs only (2.0.7)
                    if( eibcon[loop].channelid == 0 || eibcon[loop].loopback == loopbackOn ||
                        eibcon[loop].connectiontype == DEVICE_MGMT_CONNECTION ) {
                        pQueue->pending_eibnet &= ~(1 << loop);
                        // logDebug( THIS_MODULE, "Do not send to connection %d", eibcon[loop].connectionid );
                    } else if( pending & 0x01 ) {
                        // send request
                        // mark for resend after 5 seconds if not acknowledged
                        // keep the order of requests per connection: never send a request while an older one
                        // is still unacknowledged (the acknowledgement may arrive while we walk the queue)
                        if( blocked & ((connmask_t)1 << loop) ) {
                            // older request outstanding - wait
                        } else if( eibcon[loop].nextsend.tv_sec != 0 ) {
                            blocked |= ((connmask_t)1 << loop);
                        } else {
                            // only forward requests not marked for later resending
                            if( eibcon[loop].counter >= MAX_RESENDS ) {
                                // give up after 3 retries,
                                // mark request as done for this connection,
                                // and clear connection
                                pQueue->pending_eibnet &= ~(1 << loop);
                                eibNetClearConnection( &eibcon[loop], 0 );
                                logDebug( THIS_MODULE, "Connection %d timed out - cleared", eibcon[loop].connectionid );
                            } else {
                                // send request
                                // upon receiving the corresponding ack, eibNetIpServer() will clear pending flag of queue entry
                                logDebug( THIS_MODULE, "%sSend request to connection %d (%d)",
                                          (eibcon[loop].counter == 0) ? "" : "Re-", eibcon[loop].connectionid, eibcon[loop].counter );
                                eibNetDistribute( THIS_MODULE, pQueue, loop );
                                eibcon[loop].nextsend.tv_sec = now.tv_sec + ACKNOWLEDGEMENT_TIMEOUT;
                                eibcon[loop].nextsend.tv_usec = now.tv_usec;
                                if( resend.tv_sec == 0 ) {
                                    // if it is not 0, it must be less than (or equal to) this
                                    resend.tv_sec = eibcon[loop].nextsend.tv_sec;
                                    resend.tv_usec = eibcon[loop].nextsend.tv_usec;
                                }
                                eibcon[loop].counter++;
                                blocked |= ((connmask_t)1 << loop);
                            }
                        }
                    }
                }
            }
            
            // mark server connections as done
            if( pQueue->pending_eibnet == 0 ) {
                pQueue = queueMarkDone( THIS_MODULE, pQueue, queueModuleServer );
            } else {
                pQueue = queueGetNext( THIS_MODULE, pQueue, queueModuleServer );
            }
            pth_yield( NULL );
            gettimeofday( &now, NULL );
        }
        
        // an acknowledgement received while we walked the queue frees the connection for its next request
        // (its notification may have been lost because we were not waiting): walk again right away
        for( loop = 1; loop <= EIBNETIP_MAXCONNECTIONS; loop++ ) {
            if( (blocked & ((connmask_t)1 << loop)) && eibcon[loop].channelid != 0 && eibcon[loop].nextsend.tv_sec == 0 ) {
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
        logDebug( THIS_MODULE, "Next wake-up call @ %d", (secs == 0) ? resend.tv_sec : secs );
    }
    
    return( NULL );     // will never get here, but required to make PPC compiler happy
}


/*
 * KNXnet/IP NAT mode ("route back")
 * an HPAI with IP address 0.0.0.0 and/or port 0 means: answer to the source address/port
 * of the received datagram. Replace such fields in the request by the sender's address,
 * so all later code (responses, connection table, data endpoint, own source address) works
 * with the real endpoint. HPAIs with real addresses are not touched.
 */
static int routeBackHPAI( uint8_t *hpai, uint8_t *end, struct sockaddr_in *client, const char *what )
{
    EIBNETIP_HPAI   tmp;
    char            ip_text[BUFSIZE_IPADDR];

    if( hpai + sizeof( EIBNETIP_HPAI ) > end || hpai[0] != sizeof( EIBNETIP_HPAI )) {
        return( 0 );
    }
    memcpy( &tmp, hpai, sizeof( EIBNETIP_HPAI ));       // packed & unaligned in the buffer
    if( tmp.ip != 0 && tmp.port != 0 ) {
        return( 0 );
    }
    if( tmp.ip == 0 ) {
        tmp.ip = client->sin_addr.s_addr;
    }
    if( tmp.port == 0 ) {
        tmp.port = client->sin_port;
    }
    memcpy( hpai, &tmp, sizeof( EIBNETIP_HPAI ));
    logDebug( THIS_MODULE, "NAT mode: %s endpoint routed back to %s:%d", what, ip_addr( tmp.ip, ip_text ), ntohs( tmp.port ));
    return( 1 );
}

static void routeBack( uint8_t *buf, int len, struct sockaddr_in *client )
{
    uint8_t     *end = buf + len;
    uint16_t    servicetype;

    eibnetNATRequest = 0;           // reset for every datagram
    eibnetSrcIp      = client->sin_addr.s_addr;     // sender, used to check the channel owner (2.0.8)
    eibnetSrcPort    = client->sin_port;
    if( len < 6 + (int)sizeof( EIBNETIP_HPAI ) || buf[0] != HEADER_SIZE_10 ) {
        return;
    }
    servicetype = (buf[2] << 8) | buf[3];
    switch( servicetype ) {
        case SEARCH_REQUEST:
        case DESCRIPTION_REQUEST:
            routeBackHPAI( &buf[6], end, client, "control" );
            break;
        case CONNECT_REQUEST:
            // NAT mode: the connect response then carries a route-back data endpoint (0.0.0.0:0), like KNX IP interfaces do
            eibnetNATRequest  = routeBackHPAI( &buf[6], end, client, "control" );
            eibnetNATRequest |= routeBackHPAI( &buf[6 + buf[6]], end, client, "data" );
            break;
        case CONNECTIONSTATE_REQUEST:
        case DISCONNECT_REQUEST:
            routeBackHPAI( &buf[8], end, client, "control" );
            break;
    }
}

/*
 * EIBnetServer thread
 * 
 * setup udp receiver for eibnet/ip packets
 * for each packet, call server handler which calls selected functions
 * 
 */
void *EIBnetServer( void *arg )
{
    struct sockaddr_in      server, client;
    struct sockaddr_in      *ipaddr;
    struct ip_mreq          mcfg;
    struct ifconf           *ifnetconfig;
    struct ifreq            *ifconfig;
    pth_attr_t              thread_attr;
    sigset_t                signal_set;
    unsigned char           *buf;
    int                     addrlen;
    ssize_t                 bytes_read;
    int                     len;
    int                     tmp;
    char                    *dump;
    char                    ip_text[BUFSIZE_IPADDR];
    eSecAddrType            secType;
    eSecAddrType            rawType;
    int                     rule;
    
    logInfo( THIS_MODULE, msgStartupEIBnetServer );

    /* block signals */
    pth_sigmask( SIG_SETMASK, NULL, &signal_set);
    sigaddset( &signal_set, SIGUSR1 );
    sigaddset( &signal_set, SIGUSR2 );
    sigaddset( &signal_set, SIGINT );
    sigaddset( &signal_set, SIGPIPE );
    pth_sigmask( SIG_SETMASK, &signal_set, NULL );
    
    /*
     * initialize connection table
     */
    for( tmp = 1; tmp <= EIBNETIP_MAXCONNECTIONS; tmp++ ) {
        eibNetClearConnection( &eibcon[tmp], 0 );
    }
    buf = NULL;
    
    /*
     * register shutdown callback handler to clean up
     */
    tid_receiver = pth_self();
    callbacks[shutdownEIBnetServer].func = serverShutdown;
    callbacks[shutdownEIBnetServer].flag = 1;

    /*
     * start forwarder thread
     */
    thread_attr = pth_attr_new();
    pth_attr_set( thread_attr, PTH_ATTR_JOINABLE, FALSE );
    pth_attr_set( thread_attr, PTH_ATTR_NAME, "EIBnetServerForward" );
    if( (tid_fwdserver = pth_spawn( thread_attr, EIBnetServerForward, NULL )) == NULL ) {
        logFatal( THIS_MODULE, msgInitThread );
        Shutdown();
    }
    pth_attr_destroy( thread_attr );
    
    // open socket to receive EIBnet/IP packets on
    bzero( (void *)&server, sizeof( server ));
    server.sin_family = AF_INET;
    server.sin_addr.s_addr = config.eib_ip;
    server.sin_port = htons( config.eib_port );
    
    sock_eibserver = socket( PF_INET, SOCK_DGRAM, IPPROTO_UDP );
    
    tmp = 1;
    if( setsockopt( sock_eibserver, SOL_SOCKET, SO_REUSEADDR, &tmp, sizeof( tmp )) < 0 ) {
        logDebug( THIS_MODULE, "Unable to set address reusable: %d - %s", errno, strerror( errno ));
    }
    
    // on all network interfaces connected to system (except lo)
    // enable multicast receiption on EIBnet/IP port
    ifnetconfig = allocMemory( THIS_MODULE, sizeof( struct ifconf ), "ifnetconfig" );
    buf = allocMemory( THIS_MODULE, BUFSIZ, "multicast work" );
    ifnetconfig->ifc_len = BUFSIZ;
    ifnetconfig->ifc_buf = (char *)buf;
    if( ioctl( sock_eibserver, SIOCGIFCONF, ifnetconfig ) != 0 || ifnetconfig->ifc_len == BUFSIZ ) {
        logError( THIS_MODULE, msgEIBnetNoMCast, errno, strerror( errno ));
    } else {
        ifconfig = ifnetconfig->ifc_req;
        for( tmp = ifnetconfig->ifc_len / sizeof( struct ifreq ); --tmp >= 0; ifconfig++ ) {
            if( strcmp( ifconfig->ifr_name, "lo" ) == 0 ) {
                // skip interface 'lo' - we are not expecting multicast requests on it
                continue;
            }
            ipaddr = (struct sockaddr_in *) &ifconfig->ifr_addr;
            if( config.eib_ip != 0 && ipaddr->sin_addr.s_addr != config.eib_ip ) {
                // skip interface - address not defined as listener
                logDebug( THIS_MODULE, "Skipping multicast activation for %s", ip_addr( ipaddr->sin_addr.s_addr, ip_text ));
                continue;
            }
            mcfg.imr_multiaddr.s_addr = inet_addr( EIBNETIP_MULTICAST_ADDRESS );
            mcfg.imr_interface.s_addr = ipaddr->sin_addr.s_addr;
            logDebug( THIS_MODULE, "Activating multicast receiption on %s", ip_addr( mcfg.imr_interface.s_addr, ip_text ));
            if( setsockopt( sock_eibserver, IPPROTO_IP, IP_ADD_MEMBERSHIP, &mcfg, sizeof( mcfg )) < 0 && errno != EADDRINUSE ) {
                // if system has more than one IP address on same subnet, setsockopt() will fail
                // with "address already in use" - it still works, though, and instead of
                // doing some complicated stuff to detect such situations, simply ignore this error
                logError( THIS_MODULE, msgEIBnetNoMCast, errno, strerror( errno ));
            }
        }
    }
    free( buf );
    free( ifnetconfig );
    buf = NULL;     // important!!!
    
    if( sock_eibserver < 0 || bind( sock_eibserver, (struct sockaddr*)&server, sizeof( server )) == -1 ) {
        logCritical( THIS_MODULE, msgEIBnetSocket, errno );
        serverShutdown();
    }
    
    addrlen = sizeof( client );
    while( true ) {
        pth_yield( NULL );
        
        // the request buffer - will be freed by EIBnetTunnelForward
        if( buf == NULL ) {
            buf = allocMemory( THIS_MODULE, EIBNETIP_FRAME_SIZE, "Receive buffer" );                     // too big ??? !!!
        }
        bzero( (void *)&client, sizeof( client ));

        while( true ) {
            pth_yield( NULL );
            bytes_read = pth_recvfrom( sock_eibserver, (void*)buf, EIBNETIP_FRAME_SIZE, MSG_DONTWAIT, (struct sockaddr*)&client, (socklen_t *)&addrlen );
            if( bytes_read == -1 ) {
                if( errno == EAGAIN ) {
                    // socket is non-blocking and no data available yet
                    continue;
                } else {
                    // error condition on socket
                    logDebug( THIS_MODULE, "Error reading EIBnet/IP request from client - ignoring: %d - %s", errno, strerror( errno ));
                    break;
                }
            }
            if( bytes_read > 0 ) {
                if( bytes_read >= EIBNETIP_FRAME_SIZE ) {
                    logDebug( THIS_MODULE, "Maximum frame size matched or exceeded (%d bytes)", bytes_read );
                }
                break;
            }
        }
        if( bytes_read == -1 ) {
            // handle error condition on socket
            continue;
        }
        len = (int)bytes_read;
        
        /*
         * security check (2.0.12: once [eibnetip] has rules, an address that matches none is dropped like 'deny',
         * so it cannot open a channel and gets no bus traffic)
         */
        rawType = securityCheck( config.secEIBnetip, client.sin_addr.s_addr, &rule );
        secType = (rawType > config.maxAuthEIBnet) ? config.maxAuthEIBnet : rawType;     // maxauth deny: refused like deny
        if( secType == secAddrTypeDeny ) {
            // blocked address - skip request
            if( rawType != secAddrTypeDeny ) {
                logVerbose( THIS_MODULE, msgSecurityMaxAuth, ip_addr( client.sin_addr.s_addr, ip_text ), ntohs( client.sin_port ));
            } else if( rule >= 0 ) {
                logVerbose( THIS_MODULE, msgSecurityBlock, ip_addr( client.sin_addr.s_addr, ip_text ), ntohs( client.sin_port ), rule );
            } else {
                logVerbose( THIS_MODULE, msgSecurityNoRule, ip_addr( client.sin_addr.s_addr, ip_text ), ntohs( client.sin_port ));
            }
            continue;
        } else if( rule >= 0 ) {
            logDebug( THIS_MODULE, "Request from %s:%d allowed due to rule %d", ip_addr( client.sin_addr.s_addr, ip_text ), ntohs( client.sin_port ), rule );
        }
        
        routeBack( buf, len, &client );

        dump = hexdump( EIBNETIP_SERVER, buf, len );
        logTraceServer( EIBNETIP_SERVER, msgFrameReceived, ip_addr( client.sin_addr.s_addr, ip_text ), ntohs( client.sin_port ), dump );
        free( dump );
        statsTotalReceived++;
        if( len >= 0 ) {
            if( secType > config.maxAuthEIBnet ) {
                secType = config.maxAuthEIBnet;
            }
            if( (tmp = EIBnetIPProtocolHandler( EIBNETIP_SERVER, buf, len, secType )) != 0 ) {
            	if( tmp == -2 ) {
                    logVerbose( THIS_MODULE, msgSecurityBlock, ip_addr( client.sin_addr.s_addr, ip_text ), ntohs( client.sin_port ), rule );
            	}  else if( tmp > 0 ) {
	                // request has not finished completely
	                // allocate new buffer
	                // old one will/must be freed by other code (e.g. eibTunnelForward)
	                buf = NULL;
            	} else {
            		// maybe should abort connection here
            	}
            }
        }
    }
    
    return( NULL );     // will never get here, but required to make PPC compiler happy
}
