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


#define _GNU_SOURCE
#include <stdio.h>
#include <features.h>
#include <string.h>
#include <stdlib.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <sys/ioctl.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <net/if.h>
#include <time.h>

#include "include/pthcompat.h"

#include "eibnetmux.h"
#include "include/log.h"
#include "include/eibnetip_private.h"

#define THIS_MODULE NULL

/*
 * Globals
 */


/*
 * local function declarations
 */
#define CHECK_DUPLICATE     0xFF        // internal result of checkConnection(): repeated request

// handlers for various eibnet/ip layers
static void     handleCore( void *system, uint8_t *rcvdata, uint16_t rcvdatalen );
static void     handleDeviceManagement( void *system, uint8_t *rcvdata, uint16_t rcvdatalen );
static int      handleTunneling( void *system, uint8_t *rcvdata, uint16_t rcvdatalen );

// handlers for eibnet/ip core
static void     handleSearchRequest( void *system, uint8_t *rcvdata, uint16_t rcvdatalen );
static void     handleDescriptionRequest( void *system, uint8_t *rcvdata, uint16_t rcvdatalen );
static void     handleConnectRequest( void *system, uint8_t *rcvdata, uint16_t rcvdatalen );
static void     handleConnectResponse( void *system, uint8_t *rcvdata, uint16_t rcvdatalen );
static void     handleConnectionstateRequest( void *system, uint8_t *rcvdata, uint16_t rcvdatalen );
static void     handleConnectionstateResponse( void *system, uint8_t *rcvdata, uint16_t rcvdatalen );
static void     handleDisconnectRequest( void *system, uint8_t *rcvdata, uint16_t rcvdatalen );
static void     handleDisconnectResponse( void *system, uint8_t *rcvdata, uint16_t rcvdatalen );

// helper functions
static uint8_t  checkConnection( void *system, EIBNETIP_CONNECTION *connection, EIBNETIP_COMMON_CONNECTION_HEADER *head );
static int      fromChannelOwner( void *system, EIBNETIP_CONNECTION *conn, const char *what );
static uint8_t  checkAcknowledgement( void *system, EIBNETIP_CONNECTION *connection, EIBNETIP_COMMON_CONNECTION_HEADER *conn_head );
static void     PrepareDeviceInformationDIB( EIBNETIP_DEVINF_DIB *dib, uint32_t my_ip );
static EIBNETIP_SUPPFAM_DIB *PrepareSupportedServicesDIB( void *system );

// cEMI functions
static void     cEMI_Mgmt_Server( void *system, uint8_t channelid, uint8_t *rcvdata, uint16_t rcvdatalen );
static void     mgmtServerRequest( void *system, uint8_t connid, uint8_t *rcvdata, uint16_t rcvdatalen );
static void     mgmtServerAck( void *system, uint8_t connid, EIBNETIP_COMMON_CONNECTION_HEADER *conn_head );


/*
 * minimum total length (header included) of each service type handled below (1.0.1)
 */
static uint16_t minimumLength( uint16_t servicetype )
{
    switch( servicetype ) {
        case SEARCH_REQUEST:                                    // HPAI
        case DESCRIPTION_REQUEST:
            return( sizeof( EIBNETIP_HEADER ) + 8 );
        case CONNECT_REQUEST:                                   // 2 HPAI + CRI (device management: 2 bytes)
            return( sizeof( EIBNETIP_HEADER ) + 8 + 8 + 2 );
        case CONNECT_RESPONSE:                                  // channel id + status (data endpoint + CRD if ok)
        case CONNECTIONSTATE_RESPONSE:
        case DISCONNECT_RESPONSE:
            return( sizeof( EIBNETIP_HEADER ) + 2 );
        case CONNECTIONSTATE_REQUEST:                           // channel id + reserved + HPAI
        case DISCONNECT_REQUEST:
            return( sizeof( EIBNETIP_HEADER ) + 2 + 8 );
        case TUNNELLING_REQUEST:                                // connection header + cEMI message code
        case DEVICE_CONFIGURATION_REQUEST:
            return( sizeof( EIBNETIP_HEADER ) + sizeof( EIBNETIP_COMMON_CONNECTION_HEADER ) + 1 );
        case TUNNELLING_ACK:
        case DEVICE_CONFIGURATION_ACK:
            return( sizeof( EIBNETIP_HEADER ) + sizeof( EIBNETIP_COMMON_CONNECTION_HEADER ));
        default:
            return( sizeof( EIBNETIP_HEADER ));
    }
}

/*
 * cEMI L_Data frame consistent with the received length (1.0.1)
 * message code, additional info length + info, ctrl1, ctrl2, source, destination, length, TPCI, length data bytes
 */
static boolean validLData( uint8_t *cemi, int cemilen )
{
    int     addil;

    if( cemilen < 2 ) return( FALSE );
    addil = cemi[1];
    if( cemilen < 2 + addil + 8 ) return( FALSE );
    return( cemilen >= 2 + addil + 8 + cemi[2 + addil + 6] ? TRUE : FALSE );
}

/**
 * implements eibnet/ip core
 * handles client & server side
 * e.g. SEARCH_REQUESTS, DESCRIPTION_REQUESTS, TUNNELLING_REQUESTS, ...
 **/
int EIBnetIPProtocolHandler( void *system, uint8_t *rcvdata, uint16_t rcvdatalen )
{
    // CEMI_L_DATA_MESSAGE     cemi;        // used for routing
    // EIBFRAME                eib;         //  "          "
    EIBNETIP_HEADER         *head;
    int                     not_done;
    
    // get eibnet/ip header
    if( rcvdatalen < sizeof( EIBNETIP_HEADER )) {
        logDebug( system, "Protocol - Packet too short (%d bytes)", rcvdatalen );
        return( -1 );
    }
    head = (EIBNETIP_HEADER *) rcvdata; 
    
    // fix endian format
    head->servicetype = ntohs( head->servicetype );
    head->totalsize   = ntohs( head->totalsize );
    
    // perform some checks on packet
    // @todo: send error codes to sender
    if( head->headersize != HEADER_SIZE_10 ) {
        // wrong header size
        logDebug( system, "Protocol - Wrong header_size." );
        return( -1 );
    }
    if( head->version != EIBNETIP_VERSION_10 ) {
        // wrong version
        logDebug( system, "Protocol - Unsupported version." );
        return( -1 );
    }
    if( head->totalsize != rcvdatalen ) {
        // hmm... something went seriously wrong
        logDebug( system, "Protocol - Datasize does not match total size of packet" );
        return( -1 );
    }
    if( rcvdatalen < minimumLength( head->servicetype )) {
        // too short for its service type: the handlers below rely on this check (1.0.1)
        logDebug( system, "Protocol - Service type 0x%04x: packet too short (%d bytes)", head->servicetype, rcvdatalen );
        return( -1 );
    }
    
    // pass data to next layer according to service type
    not_done = 0;
    switch( head->servicetype >> 8 ) {
        case EIBNETIP_CORE:
            handleCore( system, rcvdata, head->totalsize );
            break;
        case EIBNETIP_DEVMGMT:
            handleDeviceManagement( system, rcvdata, head->totalsize );
            break;
        case EIBNETIP_TUNNELING:
            not_done = handleTunneling( system, rcvdata, head->totalsize );
            break;                  

        // -- not implemented --
        // case EIBNETIP_ROUTING:
        //     // hack
        //     // smoke up eib bus and pass every ip packet to bus
        //     eibCemiExtract( &cemi, &rcvdata[6] );
        //     
        //     eibCemiInitFrame( &eib, &cemi );
        // 
        //     sendEIBframe( UART_KNX0, &eib );
        //     
        //     break;

        // @todo: handle other layers
        
        default:
            logDebug( system, "Unsupported layer service type 0x%02x%02x.", head->servicetype >> 8, head->servicetype & 0xFF );
            break;
    }

    return( not_done );
}

/**
 * handles core service type
 **/
static void handleCore( void *system, uint8_t *rcvdata, uint16_t rcvdatalen )
{
    EIBNETIP_HEADER *head;

    // get eibnet/ip header
    head = (EIBNETIP_HEADER *) rcvdata;

    // pass data to next layer according to service type
    switch( head->servicetype ) {
        case SEARCH_REQUEST:
            handleSearchRequest( system, &rcvdata[head->headersize], head->totalsize - head->headersize );
            break;
        case DESCRIPTION_REQUEST:
            handleDescriptionRequest( system, &rcvdata[head->headersize], head->totalsize - head->headersize );
            break;
        case CONNECT_REQUEST:
            handleConnectRequest( system, &rcvdata[head->headersize], head->totalsize - head->headersize );
            break;
        case CONNECT_RESPONSE:
            handleConnectResponse( system, &rcvdata[head->headersize], head->totalsize - head->headersize );
            break;
        case CONNECTIONSTATE_REQUEST:
            handleConnectionstateRequest( system, &rcvdata[head->headersize], head->totalsize - head->headersize );
            break;
        case CONNECTIONSTATE_RESPONSE:
            handleConnectionstateResponse( system, &rcvdata[head->headersize], head->totalsize - head->headersize );
            break;
        case DISCONNECT_REQUEST:
            handleDisconnectRequest( system, &rcvdata[head->headersize], head->totalsize - head->headersize );
            break;
        case DISCONNECT_RESPONSE:
            handleDisconnectResponse( system, &rcvdata[head->headersize], head->totalsize - head->headersize );
            break;
        default:
            logDebug( system, "Unsupported core service type 0x%02x.", head->servicetype );
            break;
    }
}

/**
 * handle Device Management Service Type
 **/
static void handleDeviceManagement( void *system, uint8_t *rcvdata, uint16_t rcvdatalen )
{
    EIBNETIP_COMMON_CONNECTION_HEADER ret_head;
    EIBNETIP_COMMON_CONNECTION_HEADER *conn_head;
    EIBNETIP_HEADER                   *req_head;
    EIBNETIP_CONNECTION               *conn;
    uint8_t                           connid;

    req_head = (EIBNETIP_HEADER *) rcvdata;
    conn_head = (EIBNETIP_COMMON_CONNECTION_HEADER *) &rcvdata[sizeof( EIBNETIP_HEADER )];

    // get connection
    if( system == EIBNETIP_SERVER ) {
        connid = conn_head->channelid;
        if( connid > EIBNETIP_MAXCONNECTIONS ) connid = 0;     // invalid id from the network: use the never active slot 0
        conn = &eibcon[connid];
    } else {
        connid = EIBnetClientGetConnectionById( conn_head->channelid );
        if( connid >= EIBNETIP_MAXCLIENTS ) {
            logDebug( system, "Connection %d not found in EIBnet/IP client table - ignore", conn_head->channelid );
            return;       // abort
        }
        conn = &clientcon[connid];
    }

    // server side (ETS/Calimero device management connection): own handling, see mgmtServerRequest()
    if( system == EIBNETIP_SERVER ) {
        if( conn->channelid != 0 && !fromChannelOwner( system, conn, "Device management frame" )) {
            return;             // not from the client that owns this channel: discard (2.0.8)
        }
        if( req_head->servicetype == DEVICE_CONFIGURATION_REQUEST ) {
            mgmtServerRequest( system, connid, rcvdata, rcvdatalen );
            return;
        } else if( req_head->servicetype == DEVICE_CONFIGURATION_ACK ) {
            mgmtServerAck( system, connid, conn_head );
            return;
        }
    }

    switch( req_head->servicetype ) {
        case DEVICE_CONFIGURATION_REQUEST:
            logDebug( system, "Device Management request" );
            ret_head.status = checkConnection( system, conn, conn_head );
            if( ret_head.status == CHECK_DUPLICATE ) {
                ret_head.status = E_NO_ERROR;           // repeated request: acknowledge again, do not process twice
                ret_head.structlength = sizeof( EIBNETIP_COMMON_CONNECTION_HEADER );
                ret_head.channelid = conn_head->channelid;
                ret_head.sequencecounter = conn_head->sequencecounter;
                eibNetIpSendControl( system, NULL, &conn->hpai, DEVICE_CONFIGURATION_ACK, (uint8_t *) &ret_head, sizeof( EIBNETIP_COMMON_CONNECTION_HEADER ));
                return;
            }
            if( ret_head.status != E_NO_ERROR ) 
                    return; // some sort of error, do nothing
            
            // send ack
            ret_head.structlength = sizeof( EIBNETIP_COMMON_CONNECTION_HEADER );
            ret_head.channelid = conn_head->channelid;
            ret_head.sequencecounter = conn_head->sequencecounter;
            eibNetIpSendControl( system, NULL, &conn->hpai, DEVICE_CONFIGURATION_ACK, (uint8_t *) &ret_head, sizeof( EIBNETIP_COMMON_CONNECTION_HEADER ));
            cEMI_Mgmt_Server( system, conn_head->channelid, &rcvdata[sizeof( EIBNETIP_HEADER )], rcvdatalen - sizeof( EIBNETIP_HEADER ));
            break;
        case DEVICE_CONFIGURATION_ACK:
            // this is probably the acknowledgement to the device configuration request we sent back to the client
            // upon receiving a request from it (see cEMI_Mgmt_Server())
            // it is probably safe to ignore and discard
            logDebug( system, "Device Management ack" );
            // evaluate response
            (void) checkAcknowledgement( system, conn, conn_head );
            pth_cond_notify( conn->condResponse, TRUE );
            break;
        default:
            logDebug( system, "Unsupported device management service type 0x%02x.", req_head->servicetype );
            break;
    }
}

/**
 * handles tunneling service type
 **/
static int handleTunneling( void *system, uint8_t *rcvdata, uint16_t rcvdatalen )
{
    EIBNETIP_COMMON_CONNECTION_HEADER       ret_head;
    EIBNETIP_COMMON_CONNECTION_HEADER       *conn_head;
    EIBNETIP_HEADER                         *req_head;
    EIBNETIP_CONNECTION                     *conn;
    EIBNETIP_QUEUE                          *queue;
    CEMIFRAME                               *cemiframe;
    uint8_t                                 connid;
    boolean                                 keep_buffer;
    // CEMI_L_DATA_MESSAGE                     cemi;
    // EIBFRAME                                eib;

    req_head = (EIBNETIP_HEADER *) rcvdata;
    conn_head = (EIBNETIP_COMMON_CONNECTION_HEADER *) &rcvdata[sizeof( EIBNETIP_HEADER )];
    cemiframe = (CEMIFRAME *) &rcvdata[sizeof( EIBNETIP_HEADER ) + sizeof( EIBNETIP_COMMON_CONNECTION_HEADER )];

    // get connection
    if( system == EIBNETIP_SERVER ) {
        connid = conn_head->channelid;
        if( connid > EIBNETIP_MAXCONNECTIONS ) connid = 0;     // invalid id from the network: use the never active slot 0
        conn = &eibcon[connid];
    } else {
        connid = EIBnetClientGetConnectionById( conn_head->channelid );
        if( connid >= EIBNETIP_MAXCLIENTS ) {
            logDebug( system, "Connection %d not found in EIBnet/IP client table - ignore", conn_head->channelid );
            return( -1 );       // abort
        }
        conn = &clientcon[connid];
    }

    // server: frames for an existing channel must come from the client that owns it (KNXnet/IP 03.08.04);
    // others are discarded without acknowledgement (2.0.8). Unknown channels: unchanged (see checkConnection)
    if( system == EIBNETIP_SERVER && conn->channelid != 0 && !fromChannelOwner( system, conn, "Tunnelling frame" )) {
        return( 0 );
    }

    if( conn_head->structlength != sizeof( EIBNETIP_COMMON_CONNECTION_HEADER )) {
        logDebug( system, "Tunnelling frame with connection header length %d - discarded", conn_head->structlength );
        return( 0 );
    }

    switch( req_head->servicetype ) {
        case TUNNELLING_REQUEST:
            logDebug( system, "Tunneling request" );
            if( (cemiframe->code == L_DATA_REQ || cemiframe->code == L_DATA_IND || cemiframe->code == L_DATA_CON) &&
                !validLData( (uint8_t *) cemiframe, rcvdatalen - sizeof( EIBNETIP_HEADER ) - sizeof( EIBNETIP_COMMON_CONNECTION_HEADER ))) {
                // malformed or truncated L_Data frame: discard without acknowledgement (1.0.1)
                logDebug( system, "Tunnelling request with malformed L_Data frame (%d bytes) - discarded", rcvdatalen );
                return( 0 );
            }

            // check health and consistency of connection
            // KNXnet/IP tunnelling sequence counter rules (always since 2.0.11):
            // - repeated frame (our ack got lost): acknowledge again, but do not forward it a second time
            // - wrong channel or out-of-sequence frame: discard without acknowledgement
            ret_head.status = checkConnection( system, conn, conn_head );
            if( ret_head.status == CHECK_DUPLICATE ) {
                ret_head.status          = E_NO_ERROR;
                ret_head.structlength    = sizeof( EIBNETIP_COMMON_CONNECTION_HEADER );
                ret_head.channelid       = conn_head->channelid;
                ret_head.sequencecounter = conn_head->sequencecounter;
                eibNetIpSendData( system, NULL, &conn->hpai, TUNNELLING_ACK, (uint8_t *) &ret_head, sizeof( EIBNETIP_COMMON_CONNECTION_HEADER ));
                logDebug( system, "Repeated tunneling request %d acknowledged and discarded", conn_head->sequencecounter );
                return( 0 );
            }
            if( ret_head.status != E_NO_ERROR ) {
                return( -1 );
            }
            
            // check if we can forward request
            if( system == EIBNETIP_SERVER ) {
                if( config.eibConnectionType == eibConEIBNetIPTunnel && clientcon[0].channelid == 0 ) {
                    ret_head.status = E_KNX_CONNECTION;         // no connection to forward request to
                }
            }
            
            // return ack
            ret_head.structlength    = sizeof( EIBNETIP_COMMON_CONNECTION_HEADER );
            ret_head.channelid       = conn_head->channelid;
            ret_head.sequencecounter = conn_head->sequencecounter;
            eibNetIpSendData( system, NULL, &conn->hpai, TUNNELLING_ACK, (uint8_t *) &ret_head, sizeof( EIBNETIP_COMMON_CONNECTION_HEADER ));

            if( ret_head.status != E_NO_ERROR ) {
                // don't forward if there was an error
                // abort connection after ACK
                return( -1 );
            }
            
            // add to forwarding queue and signal all waiting threads
            if( system == EIBNETIP_CLIENT ) {
                /*
                 * client only forwards L_DATA_IND requests and puts them on server queue
                 */
                if( cemiframe->code == L_DATA_IND ) {
                    // connection-oriented frames from a device to the tunnel address: only to the client that
                    // opened the transport connection (2.0.9)
                    queueAddRequestOwner( system, rcvdata, rcvdatalen, queueTypeServers, 0,
                                          tcIncoming( system, cemiframe, rcvdatalen - sizeof( EIBNETIP_HEADER ) - sizeof( EIBNETIP_COMMON_CONNECTION_HEADER )));
                    queueNotify( QUEUE_NOTIFY_SERVERS );
                    keep_buffer = TRUE;
                } else { 
                    keep_buffer = FALSE;
                }
            } else {
                /*
                 * forward L_DATA_IND to all connected clients, except originator
                 * forward L_DATA_REQ to EIBnet/IP clients
                 * reply to L_DATA_REQ with L_DATA_CON (to originator only), then
                 * convert to L_DATA_IND and send to all connected clients, except originator
                 */
                if( cemiframe->code == L_DATA_REQ ) {
                    unsigned char   *buf_con = NULL;
                    unsigned char   *buf_ind = NULL;
                    int             tc;
                    
                    // transport connection ownership (2.0.9): connection-oriented frames are not copied to the other
                    // clients; frames to a device owned by another client or to the tunnel address are not forwarded
                    tc = tcOutgoing( system, eibcon[connid].connectionid, cemiframe, rcvdatalen - sizeof( EIBNETIP_HEADER ) - sizeof( EIBNETIP_COMMON_CONNECTION_HEADER ));
                    if( tc == TC_DROP || tc == TC_REJECT ) {
                        buf_con = eibNetModifyRequest( system, rcvdata, rcvdatalen, L_DATA_CON );
                        logDebug( system, "Connection %d: Not forwarded, reply with L_DATA_CON", connid );
                        queueAddRequest( system, buf_con, rcvdatalen, queueTypeOriginator, connid );
                        if( tc == TC_REJECT ) {
                            // device busy with another client's transport connection: T_Disconnect from the device,
                            // as a device in the connected state would answer a second T_Connect (2.0.10)
                            logDebug( system, "Connection %d: Reply with T_Disconnect from the device", connid );
                            queueAddRequestOwner( system, tcRejectFrame( system, rcvdata, rcvdatalen ), rcvdatalen,
                                                  queueTypeOriginator, connid, eibcon[connid].connectionid );
                        }
                        queueNotify( QUEUE_NOTIFY_SERVERS );
                        return( 0 );        // rcvdata was not queued: caller keeps the buffer
                    }
                    buf_con = eibNetModifyRequest( system, rcvdata, rcvdatalen, L_DATA_CON );
                    if( tc == TC_UNCHANGED ) {
                        buf_ind = eibNetModifyRequest( system, rcvdata, rcvdatalen, L_DATA_IND );
                    }
                    
                    logDebug( system, "Connection %d: Forward L_DATA_REQ to EIBnet/IP client", connid );
                    queueAddRequest( system, rcvdata, rcvdatalen, queueTypeClients, 0 );
                    queueNotify( queueModuleClient );
                    logDebug( system, "Connection %d: Reply with L_DATA_CON", connid );
                    queueAddRequest( system, buf_con, rcvdatalen, queueTypeOriginator, connid );
                    if( buf_ind != NULL ) {
                        logDebug( system, "Connection %d: Send L_DATA_IND to all connected clients (except itself)", connid );
                        queueAddRequest( system, buf_ind, rcvdatalen, queueTypeServers | queueTypeExcludeEibnet, connid );
                    }
                    queueNotify( QUEUE_NOTIFY_SERVERS );
                    keep_buffer = TRUE;
                } else if( cemiframe->code == L_DATA_IND ) {
                    logDebug( system, "Connection %d: Forward L_DATA_IND", connid );
                    queueAddRequest( system, rcvdata, rcvdatalen, queueTypeClients | queueTypeServers | queueTypeExcludeEibnet, connid );
                    queueNotify( QUEUE_NOTIFY_SERVERS );
                    queueNotify( queueModuleClient );
                    keep_buffer = TRUE;
                } else {
                    // other cEMI messages (e.g. M_PropRead.req on a tunnel channel) are acknowledged but not
                    // forwarded: rcvdata was not queued, so the caller keeps (re-uses) the buffer
                    // (before 1.0.0 the buffer was given up here and leaked)
                    logDebug( system, "Connection %d: cEMI message code %02x not forwarded", connid, cemiframe->code );
                    keep_buffer = FALSE;
                }
            }

            return( (keep_buffer == TRUE) ? 1 : 0 );    // if not done yet (still need rcvdata), tell caller to allocate new buffer
            break;
        case TUNNELLING_ACK:
            logDebug( system, "Tunneling ack" );
            // evaluate response
            if( checkAcknowledgement( system, conn, conn_head ) == 0 ) {
                // clear pending flag of request for current connection
                if( system == EIBNETIP_SERVER ) {
                    for( queue = queueGetHead( system, queueModuleServer ); queue != NULL; queue = queueGetNext( system, queue, queueModuleServer )) {
                        if( queue->pending_eibnet & ((connmask_t)1 << connid) ) {
                            queue->pending_eibnet &= ~((connmask_t)1 << connid);
                            logDebug( system, "Cleared pending flag on connection %d (entry %d, channels = %02x, client = %02x, eibnet = %02x)",
                                      connid, queue->nr, queue->pending_channels, queue->pending_client, queue->pending_eibnet );
                            queueItemInactive( system, queue );
                            break;
                        }
                    }
                    eibcon[connid].nextsend.tv_sec = 0;
                    eibcon[connid].nextsend.tv_usec = 0;
                    eibcon[connid].counter  = 0;
                    if( eibcon[connid].condResponse != NULL ) {
                        pth_cond_notify( eibcon[connid].condResponse, TRUE );
                    }
                } else {        // system = EIBNETIP_CLIENT
                    for( queue = queueGetHead( system, queueModuleClient ); queue != NULL; queue = queueGetNext( system, queue, queueModuleClient )) {
                        if( queue->pending_client & ((clientmask_t)1 << connid) ) {
                            queue->pending_client &= ~((clientmask_t)1 << connid);
                            logDebug( system, "Cleared pending flag on EIBnet/IP client connection %d (entry %d, channels = %02x, client = %02x, eibnet = %02x)",
                                      connid, queue->nr, queue->pending_channels, queue->pending_client, queue->pending_eibnet );
                            queueItemInactive( system, queue );
                            break;
                        }
                    }
                    clientcon[connid].nextsend.tv_sec = 0;
                    clientcon[connid].nextsend.tv_usec = 0;
                    clientcon[connid].counter  = 0;
                    if( clientcon[connid].condResponse != NULL ) {
                        pth_cond_notify( clientcon[connid].condResponse, TRUE );
                    }
                }

                // wakeup tunneling sender to send next entry (if available)
                // otherwise, it would wait until old .nextsend
                queueNotify( (system == EIBNETIP_SERVER) ? queueModuleServer : queueModuleClient );
            }
            break;
        default:
            logDebug( system, "Unsupported tunnelling service type 0x%02x.", req_head->servicetype );
            break;
    }
    return( 0 );
}


/**
 * server (2.0.8): does the current datagram come from the client that owns this channel?
 * The sender is the UDP source of the datagram (eibnetSrcIp/Port, set by the server receiver). It must be
 * one of the owner's own endpoints: its address is the owner's control or data endpoint address or the
 * source address of its CONNECT_REQUEST, and its port is the owner's control or data endpoint port or the
 * source port of its CONNECT_REQUEST. In NAT mode the stored endpoints are the routed-back source
 * addresses. Without this, a client that still heartbeats a channel id from an earlier eibnetmux run
 * (e.g. openHAB after an eibnetmux restart) was answered E_NO_ERROR on another client's channel.
 **/
static int fromChannelOwner( void *system, EIBNETIP_CONNECTION *conn, const char *what )
{
    char    ip_text[BUFSIZE_IPADDR];
    char    ip_text2[BUFSIZE_IPADDR];

    if( conn->channelid != 0 &&
        (eibnetSrcIp   == conn->hpaiControl.ip   || eibnetSrcIp   == conn->hpai.ip   || eibnetSrcIp   == conn->connectSrcIp) &&
        (eibnetSrcPort == conn->hpaiControl.port || eibnetSrcPort == conn->hpai.port || eibnetSrcPort == conn->connectSrcPort) ) {
        return( 1 );
    }
    logDebug( system, "%s for channel %d from %s:%d rejected - channel belongs to %s:%d", what, conn->channelid,
              ip_addr( eibnetSrcIp, ip_text ), ntohs( eibnetSrcPort ), ip_addr( conn->hpaiControl.ip, ip_text2 ), ntohs( conn->hpaiControl.port ));
    return( 0 );
}

/**
 * checks connection header
 * e.g sequence number, channelid, ...
 * increments receiver sequence counter
 **/
static uint8_t checkConnection( void *system, EIBNETIP_CONNECTION *connection, EIBNETIP_COMMON_CONNECTION_HEADER *head )
{
    // returns E_NO_ERROR, CHECK_DUPLICATE (repeated request) or an error code
    if( head->channelid != connection->channelid || connection->channelid == 0 ) {
        logDebug( system, "Invalid channel id: 0x%02x", head->channelid );
        return E_CONNECTION_ID;
    }

    if( head->sequencecounter == connection->sequencecounter_rcv ) {
        // sequence numbers match - everything ok
        // next request should have new sequence number
        connection->sequencecounter_rcv++;
    } else if( head->sequencecounter == (uint8_t)(connection->sequencecounter_rcv -1) ) {
        // client missed our ack and resent request
        // resend our reply (with same sequence number), but do not process the request again
        logDebug( system, "Repeated sequence counter: 0x%02x", head->sequencecounter );
        return CHECK_DUPLICATE;
    } else {
        // out of sequence
        logDebug( system, "Bad sequence counter: 0x%02x, expected: 0x%02x", head->sequencecounter, connection->sequencecounter_rcv );
        return E_SEQUENCE_NUMBER;
    }

    return E_NO_ERROR;
}

/**
 * checks connection header of acknowledgement
 * e.g sequence number, channelid, ...
 * increments sender sequence counter
 **/
static uint8_t checkAcknowledgement( void *system, EIBNETIP_CONNECTION *connection, EIBNETIP_COMMON_CONNECTION_HEADER *conn_head )
{
    uint8_t         result = 0;
    
    if( conn_head->channelid != connection->channelid ) {
        result = E_CONNECTION_ID;
        logDebug( system, "Wrong ack: channel id: %02x/%02x", connection->channelid, conn_head->channelid );
    }
    if( conn_head->sequencecounter != connection->sequencecounter_sent ) {
        result = E_SEQUENCE_NUMBER;
        logDebug( system, "Wrong ack: sequence counter: %02x/%02x", connection->sequencecounter_sent, conn_head->sequencecounter );
    }
    if( conn_head->status != E_NO_ERROR ) {
        result = conn_head->status;
        logDebug( system, "Wrong ack: error code : 00/%02x", conn_head->status );
    }
    if( result != 0 ) {
        // some error happened, close connection
        // client:
        //      no need to send disconnect request for client
        //      next request will return E_CONNECTION_ID
        // server:
        //      should probably send disconnect request
        eibNetClearConnection( connection, 0 );
    } else {
        connection->sequencecounter_sent++;
    }
    
    logDebug( system, "Ack checked: %02x", result );
    return( result );
}

/**
 * helper function for preparing device information dib
 * memory has to be allocated outside
 * only called on server side
 **/
static void PrepareDeviceInformationDIB( EIBNETIP_DEVINF_DIB *dib, uint32_t my_ip )
{
    int                     sock;
    struct sockaddr_in      *ipaddr;
    struct ifconf           ifnetconfig;
    struct ifreq            *ifconfig;
    struct ifreq            ifr;
    int                     result;
    int                     loop;
    char                    *ifname;
    char                    mac_address[6];
    char                    buf[BUFSIZ];
    char                    ip_text[BUFSIZE_IPADDR];
    
    // find interface for my ip address
    sock = socket( PF_INET, SOCK_DGRAM, IPPROTO_UDP );
    ifnetconfig.ifc_len = BUFSIZ;
    ifnetconfig.ifc_buf = buf;
    ifname = "eth0";     // default: assume eth0
    if( ioctl( sock, SIOCGIFCONF, &ifnetconfig ) == 0 ) {
        ifconfig = ifnetconfig.ifc_req;
        for( loop = ifnetconfig.ifc_len / sizeof( struct ifreq ); --loop >= 0; ifconfig++ ) {
            ipaddr = (struct sockaddr_in *) &ifconfig->ifr_addr;
            logDebug( logModuleEIBnetServer, "Checking %s", ip_addr( ipaddr->sin_addr.s_addr, ip_text ));
            if( ipaddr->sin_addr.s_addr == my_ip ) {
                ifname = ifconfig->ifr_name;
                break;
            }
        }
    }
    logDebug( logModuleEIBnetServer, "Interface found: %s", ifname );
    
    memset( &mac_address, '\0', sizeof( mac_address ));
    memset( &ifr, '\0', sizeof( ifr ));
    strcpy( ifr.ifr_name, ifname );
    result = ioctl( sock, SIOCGIFHWADDR, &ifr );
    close( sock );

    if( result == 0 ) {
        memcpy( mac_address, ifr.ifr_hwaddr.sa_data, 6 );
    }

    dib->structlength                       = sizeof( EIBNETIP_DEVINF_DIB );
    dib->descriptiontypecode                = DEVICE_INFO;
    dib->knxmedium                          = CONFIG_KNXMEDIUM;
    dib->devicestatus                       = 0x00;                                 // not in programming mode (0x01 before 1.0.1)
    dib->eibaddress                         = htons( clientcon[0].knxaddress );
    dib->projectinstallationidentifier      = PROJECT_INSTALLATION_ID;
    dib->serialnumber[0]                    = CONFIG_SN0;
    dib->serialnumber[1]                    = CONFIG_SN1;
    dib->serialnumber[2]                    = CONFIG_SN2;
    dib->serialnumber[3]                    = CONFIG_SN3;
    dib->serialnumber[4]                    = CONFIG_SN4;
    dib->serialnumber[5]                    = CONFIG_SN5;
    dib->multicastaddress                   = htonl( SYSTEM_SETUP_MULTICAST_ADDRESS );
    memcpy( dib->macaddress, mac_address, 6 );
    memset( dib->name, '\0', 30 );
    snprintf( (char *)dib->name, 30, "%s %s", PROGRAM_NAME, VERSION );      // e.g. "eibnetmux_light 1.0.0"
}

/**
 * helper function for preparing supported services dib
 * memory has to be allocated outside
 * only called on server side
 **/
#define NR_SUPPORTED_SERVICES   3
static EIBNETIP_SUPPFAM_DIB *PrepareSupportedServicesDIB( void *system )
{
    EIBNETIP_SUPPFAM_DIB    *supp;
    uint8_t                 *supported;
    int                     i = 0;                          // index to services data

    supp = allocMemory( system, sizeof( EIBNETIP_SUPPFAM_DIB ) + NR_SUPPORTED_SERVICES * 2 -1, "SUPP SERVICES" );
    supported = allocMemory( system, NR_SUPPORTED_SERVICES * 2, "SUPP TABLE" );

    supported[i++] = EIBNETIP_CORE;
    supported[i++] = 0x01;
    
    supported[i++] = EIBNETIP_DEVMGMT;
    supported[i++] = 0x01;

    supported[i++] = EIBNETIP_TUNNELING;
    supported[i++] = 0x01;

    // supported[i++] = EIBNETIP_ROUTING;
    // supported[i++] = 0x01;
    
    /*
     * should check for correct number of service entries
     * 
    if( i != NR_SUPPORTED_SERVICES ) {
        logDebug( system, "Error in setting up SupportedServicesDIB (expected %d entries, got %d)", NR_SUPPORTED_SERVICES, i );
    }
    */
    supp->structlength = 2 + ( NR_SUPPORTED_SERVICES * 2 );
    supp->descriptiontypecode = SUPP_SVC_FAMILIES;
    memcpy( &supp->serviceidandversion, supported, NR_SUPPORTED_SERVICES * 2 );
    free( supported );
    
    return( supp );
}

/**
 * handles search requests from eibnet/ip clients
 **/
static void handleSearchRequest( void *system, uint8_t *rcvdata, uint16_t rcvdatalen )
{
    char                    *response;            // search response
    EIBNETIP_HPAI           *hpai_own;            // own control endpoint
    EIBNETIP_DEVINF_DIB     *dib;                 // device information dib
    EIBNETIP_SUPPFAM_DIB    *supp;                // supported services dib
    EIBNETIP_HPAI           *hpai;
    int                     packetsize = 0;
    char                    *ptr;
    int                     r;
    char                    ip_text[BUFSIZE_IPADDR];
    uint32_t                src_ip = 0;

    hpai = (EIBNETIP_HPAI *) rcvdata;
    if( system != EIBNETIP_SERVER ) {
        logDebug( system, "Client received SearchRequest from %s:%d - do nothing", ip_addr( hpai->ip, ip_text ), ntohs( hpai->port ));
        return;
    }

    // extract discovery endpoint
    logDebug( system, "SearchRequest from %s:%d", ip_addr( hpai->ip, ip_text ), ntohs( hpai->port ));

    // prepare own hpai endpoint
    hpai_own = allocMemory( system, sizeof( EIBNETIP_HPAI ), "Search HPAI" );
    hpai_own->structlength = sizeof( EIBNETIP_HPAI );        // struct_length
    hpai_own->hostprotocol = hpai->hostprotocol;
    hpai_own->port         = htons( config.eib_port );
    packetsize += hpai_own->structlength;
    
    // get my ip address for peer
    // hpai_own->ip is a packed (unaligned) member: never write it through a uint32_t pointer
    r = network_getsourceaddress( hpai->ip, &src_ip );
    hpai_own->ip = src_ip;
    if( r != 0 ) {
        logError( system, msgEIBnetNoSourceIP, r );
    } else {
        logDebug( system, "Source IP: %s", ip_addr( hpai_own->ip, ip_text ));
    }
    
    // prepare device information dib
    dib = allocMemory( system, sizeof( EIBNETIP_DEVINF_DIB ), "Search DIB" );
    PrepareDeviceInformationDIB( dib, hpai_own->ip );
    packetsize += dib->structlength;

    // prepare supported services dib
    supp = PrepareSupportedServicesDIB( system );
    packetsize += supp->structlength;

    // prepare search response packet        
    response = allocMemory( system, packetsize, "Search response" );
    ptr = response;
    ptr = mempcpy( ptr, hpai_own, hpai_own->structlength );
    ptr = mempcpy( ptr, dib, dib->structlength );
    ptr = mempcpy( ptr, supp, supp->structlength );
    
    eibNetIpSendControl( system, NULL, hpai, SEARCH_RESPONSE, (uint8_t *) response, packetsize );

    free( response );
    if( supp != NULL) free( supp );
    free( dib );
    free( hpai_own );
}


/**
 * handles description requests from eibnet/ip clients
 **/
static void handleDescriptionRequest( void *system, uint8_t *rcvdata, uint16_t rcvdatalen )
{
    char                        *response;            // search response
    EIBNETIP_DEVINF_DIB         *dib;                 // device information dib
    EIBNETIP_SUPPFAM_DIB        *supp;                // supported services dib
    EIBNETIP_MANUFACTURER_DIB   *manu;                // manufacturer data
    EIBNETIP_HPAI               *hpai;
    uint32_t                    my_ip;
    int                         packetsize = 0;
    int                         r;
    char                        *ptr;
    char                        ip_text[BUFSIZE_IPADDR];

    hpai = (EIBNETIP_HPAI *) rcvdata;
    if( system != EIBNETIP_SERVER ) {
        logDebug( system, "Client received DescriptionRequest from %s:%d - do nothing", ip_addr( hpai->ip, ip_text ), ntohs( hpai->port ));
        return;
    }

    // extract discovery endpoint
    logDebug( system, "DescriptionRequest from %s:%d", ip_addr( hpai->ip, ip_text ), ntohs( hpai->port ));

    // get my ip address for peer
    if( (r = network_getsourceaddress( hpai->ip, (uint32_t *)&my_ip )) != 0 ) {
        logError( system, msgEIBnetNoSourceIP, r );
        return;
    }
    
    // prepare device information dib
    dib = allocMemory( system, sizeof( EIBNETIP_DEVINF_DIB ), "Descr DIB");
    PrepareDeviceInformationDIB( dib, my_ip );
    packetsize = dib->structlength;

    // prepare supported services dib
    supp = PrepareSupportedServicesDIB( system );
    packetsize += supp->structlength;

    // prepare manufacturer data dib
    // it's optional and there's no docmentation available - leave it out
    manu = NULL;

    // prepare description response packet        
    response = allocMemory( system, packetsize, "Descr response" );
    ptr = response;
    ptr = mempcpy( ptr, dib, dib->structlength );
    ptr = mempcpy( ptr, supp, supp->structlength );
    if( manu != NULL ) {
        ptr = mempcpy( ptr, manu, manu->structlength );
    }
    
    eibNetIpSendControl( system, NULL, hpai, DESCRIPTION_RESPONSE, (uint8_t *) response, packetsize );

    free( response );
    if( manu != NULL) free( manu );
    if( supp != NULL) free( supp );
    free( dib );
}


/**
 * handles Connect Requests from client
 * and establishes connection
 **/
static void handleConnectRequest( void *system, uint8_t *rcvdata, uint16_t rcvdatalen )
{
    EIBNETIP_HPAI               *hpai_control;
    EIBNETIP_HPAI               *hpai_data;
    EIBNETIP_CRI_CRD            *cri;
    EIBNETIP_CONNECT_RESPONSE   *response;
    uint8_t                     error = E_NO_ERROR;
    int                         tmp = 0;
    uint8_t                     channelid = 0;
    time_t                      seconds;
    int                         nr_clients;
    int                         r;
    char                        ip_text[BUFSIZE_IPADDR];
    uint32_t                    src_ip = 0;

    hpai_control = (EIBNETIP_HPAI *) rcvdata;
    if( system != EIBNETIP_SERVER ) {
        logDebug( system, "Client received Connect request from %s:%d - ignore", ip_addr( hpai_control->ip, ip_text ), ntohs( hpai_control->port ));
        return;
    }

    // extract control endpoint
    logDebug( system, "ConnectRequest from %s:%d", ip_addr( hpai_control->ip, ip_text ), ntohs( hpai_control->port ));

    // extract data endpoint and cri
    // the length fields come from the network: both HPAIs must be 8 bytes and the CRI must fit (1.0.1)
    hpai_data = (EIBNETIP_HPAI *) &rcvdata[sizeof( EIBNETIP_HPAI )];
    cri = (EIBNETIP_CRI_CRD *) &rcvdata[2 * sizeof( EIBNETIP_HPAI )];
    if( hpai_control->structlength != sizeof( EIBNETIP_HPAI ) || hpai_data->structlength != sizeof( EIBNETIP_HPAI ) ||
        cri->structlength < 2 || 2 * sizeof( EIBNETIP_HPAI ) + cri->structlength > rcvdatalen ) {
        logDebug( system, "ConnectRequest with invalid HPAI/CRI length - discarded" );
        return;
    }

    // prepare own hpai endpoint
    response = allocMemory( system, sizeof( EIBNETIP_CONNECT_RESPONSE ), "Connect response" );
    response->dataendpoint.structlength = sizeof( EIBNETIP_HPAI );            // struct_length
    response->dataendpoint.hostprotocol = hpai_data->hostprotocol;
    response->dataendpoint.port         = htons( config.eib_port );
    
    // get my ip address for peer
    // dataendpoint.ip is a packed (unaligned) member: never write it through a uint32_t pointer
    r = network_getsourceaddress( hpai_control->ip, &src_ip );
    response->dataendpoint.ip = src_ip;
    if( r != 0 ) {
        logError( system, msgEIBnetNoSourceIP, r );
        free( response );
        return;
    } else {
        logDebug( system, "Source IP: %s", ip_addr( response->dataendpoint.ip, ip_text ));
    }
    
    // check, if new connection is supported
    // check for E_NO_MORE_CONNECTIONS
    // if no error, assign channelid
    error = E_NO_MORE_CONNECTIONS;
    seconds = time( NULL ) - HEARTBEAT_REQUEST_TIMEOUT;
    nr_clients = 0;
    for( tmp = 1; tmp <= EIBNETIP_MAXCONNECTIONS; tmp++ ) {
        // garbage collection of connections
        // if a connection has not seen a heartbeat for more than 120 seconds, clear it and make it available again
        if( eibcon[tmp].channelid != 0 ) {
            if( eibcon[tmp].lastHeartBeat < seconds ) {
                eibNetClearConnection( &eibcon[tmp], 0 );
            } else {
                nr_clients++;
            }
        }
        if( eibcon[tmp].channelid == 0 || memcmp( &eibcon[tmp].hpai, hpai_data, sizeof( EIBNETIP_HPAI )) == 0 ) {
            // found empty slot or existing client is trying to re-connect
            channelid = tmp;                // channelid is always > 0 and <= EIBNET_MAXCONNECTIONS
            error = E_NO_ERROR;
            break;
        }
    }
    
    // check for E_CONNECTION_TYPE and E_CONNECTION_OPTION
    // if valid, pass to next layer
    tmp = -2;        // packet length offset
    if( error == E_NO_ERROR ) {
        switch( cri->connectiontypecode ) {
            case DEVICE_MGMT_CONNECTION:
                // prepare crd
                response->crd.structlength            = 0x02;
                response->crd.connectiontypecode      = cri->connectiontypecode;
                response->crd.protocolindependentdata = 0;
                response->crd.protocoldependentdata   = 0;
                error = E_NO_ERROR;
                break;
            case TUNNEL_CONNECTION:
                if( cri->structlength == 0x04 ) {
                    // determine tunnelling layer
                    switch( cri->protocolindependentdata ) {
                        case TUNNEL_LINKLAYER:
                            if( config.tunnelmode == cri->protocolindependentdata ) {
                                // connection already in standard tunneling mode
                                eibcon[channelid].connectioninfo = TUNNEL_LINKLAYER;
                            } else if( nr_clients == 0 ) {
                                // connection mode can be changed
                                eibcon[channelid].connectioninfo = TUNNEL_LINKLAYER;
                                // notify our client side
                                EIBnetClientSwitchConnectionType( TUNNEL_LINKLAYER );
                            } else {
                                logWarning( system, msgEIBnetTypeBlocked, config.tunnelmode, cri->protocolindependentdata, "standard tunnel connection" );
                                error = E_CONNECTION_TYPE;
                            }
                            break;
                        case TUNNEL_RAW:
                            logWarning( system, msgEIBnetBadType, "Raw tunneling" );
                            error = E_CONNECTION_TYPE;
                            break;
                        case TUNNEL_BUSMONITOR:
                            logWarning( system, msgEIBnetBadType, "Bus monitor" );
                            error = E_CONNECTION_TYPE;
                            break;
                        default:
                            logWarning( system, msgEIBnetBadType, "unknown type" );
                            error = E_CONNECTION_TYPE;
                            break;
                    }
                } else {
                    // structure length not ok
                    logWarning( system, msgEIBnetBadType, "invalid length" );
                    error = E_CONNECTION_TYPE;
                }

                // prepare crd
                response->crd.structlength            = 0x04;
                response->crd.connectiontypecode      = cri->connectiontypecode;
                response->crd.protocolindependentdata = (clientcon[0].knxaddress >> 8) & 0xff;
                response->crd.protocoldependentdata   = (clientcon[0].knxaddress) & 0xff;
                tmp = 0;
                break;
            case REMLOG_CONNECTION:
                error = E_CONNECTION_TYPE;
                break;
            case REMCONF_CONNECTION:
                error = E_CONNECTION_TYPE;
                break;
            case OBJSVR_CONNECTION:
                error = E_CONNECTION_TYPE;
                break;
            default:
                logDebug( system, "Unsupported connection request. code:0x%02x", cri->connectiontypecode );
                error = E_CONNECTION_TYPE;
                break;
        }       
    }
    
    // build response
    response->channelid    = channelid;
    response->status       = error;

    // if no error occured, establish connection by adding parameters
    // to eibcon[channelid]
    if( error == E_NO_ERROR ) {
        eibcon[channelid].connectionid          = getConnectionId( system );
        logDebug( system, "New EIBnet/IP connection - id %d", eibcon[channelid].connectionid );
        eibcon[channelid].channelid             = channelid;
        eibcon[channelid].sequencecounter_rcv   = 0;
        eibcon[channelid].sequencecounter_sent  = 0;
        eibcon[channelid].connectiontype        = cri->connectiontypecode;
        eibcon[channelid].lastHeartBeat         = time( NULL );
        eibcon[channelid].status                = E_NO_ERROR;
        memcpy( &eibcon[channelid].hpai, hpai_data, sizeof( EIBNETIP_HPAI ));
        memcpy( &eibcon[channelid].hpaiControl, hpai_control, sizeof( EIBNETIP_HPAI ));
        eibcon[channelid].connectSrcIp          = eibnetSrcIp;
        eibcon[channelid].connectSrcPort        = eibnetSrcPort;
        eibcon[channelid].knxaddress            = clientcon[0].knxaddress;
        eibcon[channelid].ipSource              = response->dataendpoint.ip;
        eibcon[channelid].ipPort                = response->dataendpoint.port;
        eibcon[channelid].nextsend.tv_sec       = 0;
        eibcon[channelid].nextsend.tv_usec      = 0;
        eibcon[channelid].counter               = 0;
        eibcon[channelid].loopback              = loopbackUndefined;
        
        logVerbose( system, msgEIBnetTunnelEstablished, ip_addr( eibcon[channelid].hpai.ip, ip_text ));
        logDebug( system, "Connection established with %s:%d", ip_addr( eibcon[channelid].hpai.ip, ip_text ), ntohs( eibcon[channelid].hpai.port ));
    }
    
    // NAT mode (request had route-back HPAIs): answer with a route-back data endpoint 0.0.0.0:0,
    // as KNX IP interfaces do; the client then keeps sending to the address it used for the request.
    // eibcon[channelid].ipSource/ipPort above keep the real address.
    if( eibnetNATRequest ) {
        logDebug( system, "NAT mode: answering with route-back data endpoint" );
        response->dataendpoint.ip   = 0;
        response->dataendpoint.port = 0;
    }

    // send response frame
    // on error only channel id and status: no data endpoint and no CRD (KNXnet/IP 03.08.02; 1.0.1)
    if( error != E_NO_ERROR ) {
        response->channelid = 0;
        tmp = 2 - (int) sizeof( EIBNETIP_CONNECT_RESPONSE );
    }
    eibNetIpSendControl( system, NULL, hpai_control, CONNECT_RESPONSE, (uint8_t *) response, sizeof( EIBNETIP_CONNECT_RESPONSE ) + tmp );
    
    free( response );
}

/**
 * handles Connect Response from server
 * and activates connection
 **/
static void handleConnectResponse( void *system, uint8_t *rcvdata, uint16_t rcvdatalen )
{
    EIBNETIP_CONNECT_RESPONSE       *response;
    int                             loop;
    char                            ip_text[BUFSIZE_IPADDR];

    if( system != EIBNETIP_CLIENT ) {
        logDebug( system, "Server received Connect response - ignore" );
        return;
    }

    response = (EIBNETIP_CONNECT_RESPONSE *) rcvdata;
    if( response->status == E_NO_ERROR && rcvdatalen >= sizeof( EIBNETIP_CONNECT_RESPONSE ) && response->crd.structlength == 4 ) {
        /*
         * connection successfully established
         */
        clientcon[0].channelid            = response->channelid;
        clientcon[0].sequencecounter_sent = 0;
        clientcon[0].sequencecounter_rcv  = 0;
        clientcon[0].status               = E_NO_ERROR;
        clientcon[0].knxaddress           = (response->crd.protocolindependentdata << 8) | response->crd.protocoldependentdata;
        clientcon[0].statsPacketsSent     = 0;
        clientcon[0].statsPacketsReceived = 0;
        
        // check for loopback mode (EIBnetmux' client connects back to its eibnet/ip server)
        // at this point, both server & client sides have setup their connections completely 
        if( clientcon[0].loopback == loopbackUndefined ) {
            for( loop = 1; loop <= EIBNETIP_MAXCONNECTIONS; loop++ ) {
                if( eibcon[loop].channelid > 0 ) {
                    if( eibcon[loop].hpai.port == clientcon[0].ipPort && eibcon[loop].hpai.ip == clientcon[0].ipSource ) {
                        clientcon[0].loopback = loopbackOn;
                        eibcon[loop].loopback = loopbackOn;
                        break;
                    }
                }
            }
            if( clientcon[0].loopback == loopbackUndefined) {
                clientcon[0].loopback = loopbackOff;
            }
        }
        if( clientcon[0].loopback == loopbackOn ) {
            logInfo( system, msgEIBnetLoopbackEstablished );
        } else {
            logInfo( system, msgEIBnetTunnelEstablished, ip_addr( clientcon[0].hpai.ip, ip_text ));
        }
    } else {
        clientcon[0].status               = (response->status != E_NO_ERROR) ? response->status : E_CONNECTION_TYPE;
        logDebug( system, "Invalid connection response from server (status %02x, %d bytes)", response->status, rcvdatalen );
    }
    // signal sender thread
    pth_cond_notify( clientcon[0].condResponse, TRUE );
}

/**
 * handles Connectionstate Requests from clients
 * 
 * code is defensive and allows both sides slthough it is probably only used on server side
 **/
static void handleConnectionstateRequest( void *system, uint8_t *rcvdata, uint16_t rcvdatalen )
{
    EIBNETIP_HPAI                           *hpai_control;
    EIBNETIP_CONNECTION                     *conn;
    uint8_t                                 response[2];
    char                                    ip_text[BUFSIZE_IPADDR];
    uint8_t                                 connid;

    response[1] = E_NO_ERROR;
    
    // extract channelid
    response[0] = rcvdata[0];
    
    // extract control endpoint
    hpai_control = (EIBNETIP_HPAI *) &rcvdata[2];
    logDebug( system, "ConnectionstateRequest from %s:%d", ip_addr( hpai_control->ip, ip_text ), ntohs( hpai_control->port ));

    // get connectiion
    if( system == EIBNETIP_SERVER ) {
        connid = response[0];
        if( connid > EIBNETIP_MAXCONNECTIONS ) connid = 0;     // invalid id from the network: use the never active slot 0
        conn = &eibcon[connid];
    } else {
        connid = EIBnetClientGetConnectionById( response[0] );
        if( connid >= EIBNETIP_MAXCLIENTS ) {
            logDebug( system, "Connection %d not found in EIBnet/IP client table - ignore", response[0] );
            return;
        }
        conn = &clientcon[connid];
    }

    // no active data connection with this channelid
    if( conn->channelid == 0 ) {
            response[1] = E_CONNECTION_ID;
    } else if( system == EIBNETIP_SERVER && !fromChannelOwner( system, conn, "ConnectionstateRequest" )) {
            response[1] = E_CONNECTION_ID;          // channel belongs to another client (2.0.8)
    } else {
        // get status of data connection
        response[1] = conn->status;
        conn->lastHeartBeat = time( NULL );
    }

    // send response frame
    eibNetIpSendControl( system, NULL, hpai_control, CONNECTIONSTATE_RESPONSE, (uint8_t *) &response, 2 );
}

/**
 * handles Connectionstate responses from remote server
 **/
static void handleConnectionstateResponse( void *system, uint8_t *rcvdata, uint16_t rcvdatalen )
{
    if( system != EIBNETIP_CLIENT ) {
        logDebug( system, "Server received ConnectionState response - do nothing" );
        return;
    }

    if( rcvdata[0] != clientcon[0].channelid ) {
        logDebug( system, "Wrong heartbeat" );
    } else if( rcvdata[1] != E_NO_ERROR ) {
        logDebug( system, "Heartbeat failed - wrong status, connection closed" );
        eibNetClearConnection( &clientcon[0], 0 );
    } else {
        logDebug( system, "Heartbeat response" );
        clientcon[0].counter = 0;          // number of "outstanding" heartbeats
    }
    // signal heartbeat thread
    pth_cond_notify( clientcon[0].condResponse, TRUE );
}

        
/**
 * handles Disconnect Requests from clients
 **/
static void handleDisconnectRequest( void *system, uint8_t *rcvdata, uint16_t rcvdatalen )
{
    EIBNETIP_HPAI                           *hpai_control;
    EIBNETIP_CONNECTION                     *conn;
    uint8_t                                 response[2];
    char                                    ip_text[BUFSIZE_IPADDR];
    uint8_t                                 connid;

    response[1] = E_NO_ERROR;
    
    // extract channelid
    response[0] = rcvdata[0];
    
    // extract control endpoint
    hpai_control = (EIBNETIP_HPAI *) &rcvdata[2];
    logDebug( system, "Received DisconnectRequest from %s:%d", ip_addr( hpai_control->ip, ip_text ), ntohs( hpai_control->port ));

    // get connection
    if( system == EIBNETIP_SERVER ) {
        connid = response[0];
        if( connid > EIBNETIP_MAXCONNECTIONS ) connid = 0;     // invalid id from the network: use the never active slot 0
        conn = &eibcon[connid];
    } else {
        connid = EIBnetClientGetConnectionById( response[0] );
        if( connid >= EIBNETIP_MAXCLIENTS ) {
            logDebug( system, "Connection %d not found in EIBnet/IP client table - ignore", response[0] );
            return;
        }
        conn = &clientcon[connid];
    }

    // server: only the client that owns the channel may close it (2.0.8)
    if( system == EIBNETIP_SERVER && conn->channelid != 0 && !fromChannelOwner( system, conn, "DisconnectRequest" )) {
        response[1] = E_CONNECTION_ID;
        eibNetIpSendControl( system, NULL, hpai_control, DISCONNECT_RESPONSE, (uint8_t *) &response, 2 );
        return;
    }

    // unknown channel: E_CONNECTION_ID (1.0.1; before, E_NO_ERROR)
    if( conn->channelid == 0 ) {
        response[1] = E_CONNECTION_ID;
    }

    // close channel
    eibNetClearConnection( conn, 0 );

    // send response frame
    eibNetIpSendControl( system, NULL, hpai_control, DISCONNECT_RESPONSE, (uint8_t *) &response, 2 );
}

/**
 * handles Disconnect response from remote server
 **/
static void handleDisconnectResponse( void *system, uint8_t *rcvdata, uint16_t rcvdatalen )
{
    // on the server: ignore
    if( system == EIBNETIP_SERVER )
        return;
    
    // on the client: signal receiption to sender thread
    pth_cond_notify( clientcon[0].condResponse, TRUE );
}


/*
 * cEMI local device management server (2.0.7)
 *
 * KNX 03.06.03 (cEMI) 4.1.7 and 03.08.03 (KNXnet/IP device management).
 * A DEVICE_MGMT connection (CRI 02 03) carries cEMI M_PropRead/M_PropWrite/M_Reset requests in
 * DEVICE_CONFIGURATION_REQUESTs. Each request is acknowledged (DEVICE_CONFIGURATION_ACK) and answered
 * with a DEVICE_CONFIGURATION_REQUEST carrying the .con, using the connection's own outbound sequence
 * counter. The answer is sent without blocking the receiver thread; it is repeated once if the client
 * does not acknowledge it within DEVICE_CONFIGURATION_REQUEST_TIMEOUT (10 s), then dropped.
 * Until 2.0.6, every request got the same hardcoded M_PropRead.con (from an ETS3/N148 trace) with an
 * uninitialised sequence counter, and the receiver thread blocked waiting for an ack it could not receive.
 */
#define MGMT_IOT_DEVICE             0x0000      // device object
#define MGMT_IOT_CEMI_SERVER        0x0008      // cEMI server object
#define MGMT_IOT_KNXNETIP           0x000B      // KNXnet/IP parameter object
#define CEMI_ERR_OUT_OF_RANGE       0x01        // cEMI error codes (03.06.03 4.1.7.3.7.2)
#define CEMI_ERR_READ_ONLY          0x05
#define CEMI_ERR_VOID_DP            0x07        // property / object does not exist
#define CEMI_ERR_INDEX_RANGE        0x09        // property index (SIX/NoE) out of range
#define MGMT_MAX_VALUE              6
#define MGMT_MAX_CEMI               (7 + MGMT_MAX_VALUE)

typedef struct {
    uint8_t     active;                 // a .con is waiting for the client's DEVICE_CONFIGURATION_ACK
    uint8_t     repeated;
    uint8_t     seq;
    uint32_t    connectionid;
    time_t      deadline;
    uint16_t    len;
    uint8_t     frame[sizeof( EIBNETIP_COMMON_CONNECTION_HEADER ) + MGMT_MAX_CEMI];
} MGMT_PENDING;

static MGMT_PENDING     mgmtPending[EIBNETIP_MAXCONNECTIONS +1];
static int              mgmtTimerRunning = 0;

/*
 * property values (all properties have exactly one element)
 * returns the value size, 0 if the object instance or property does not exist
 */
static int mgmtProperty( uint16_t iot, uint8_t oi, uint8_t pid, uint8_t *value, int *writable )
{
    *writable = 0;
    if( oi != 1 ) return( 0 );
    switch( iot ) {
        case MGMT_IOT_DEVICE:
            switch( pid ) {
                case 1:     value[0] = 0x00; value[1] = 0x00; return( 2 );                     // PID_OBJECT_TYPE
                case 11:    value[0] = CONFIG_SN0; value[1] = CONFIG_SN1; value[2] = CONFIG_SN2;  // PID_SERIAL_NUMBER (as in DESCRIPTION)
                            value[3] = CONFIG_SN3; value[4] = CONFIG_SN4; value[5] = CONFIG_SN5; return( 6 );
                case 56:    value[0] = 0x00; value[1] = 0x0F; return( 2 );                     // PID_MAX_APDULENGTH: 15
            }
            break;
        case MGMT_IOT_CEMI_SERVER:
            switch( pid ) {
                case 1:     value[0] = 0x00; value[1] = 0x08; return( 2 );                     // PID_OBJECT_TYPE
                case 51:    value[0] = 0x00; value[1] = 0x02; return( 2 );                     // PID_MEDIUM_TYPE: TP1
                case 52:    value[0] = 0x00; *writable = 1; return( 1 );                       // PID_COMM_MODE: data link layer
                case 53:    value[0] = 0x00; value[1] = 0x02; return( 2 );                     // PID_MEDIUM_AVAILABILITY: TP1
                case 64:    value[0] = 0x00; value[1] = 0x01; return( 2 );                     // PID_COMM_MODES_SUPPORTED: data link layer
            }
            break;
        case MGMT_IOT_KNXNETIP:
            switch( pid ) {
                case 1:     value[0] = 0x00; value[1] = 0x0B; return( 2 );                     // PID_OBJECT_TYPE
                case 52:    value[0] = (clientcon[0].knxaddress >> 8) & 0xff;                   // PID_KNX_INDIVIDUAL_ADDRESS
                            value[1] = clientcon[0].knxaddress & 0xff; return( 2 );
            }
            break;
    }
    return( 0 );
}

static void mgmtSendPending( void *system, uint8_t ch )
{
    eibNetIpSend( system, sock_eibserver, &eibcon[ch].hpai, DEVICE_CONFIGURATION_REQUEST, mgmtPending[ch].frame, mgmtPending[ch].len );
}

/*
 * repeats an unacknowledged .con once after 10 s and drops it 10 s later
 * runs only while something is pending
 */
static void *mgmtTimer( void *arg )
{
    MGMT_PENDING    *p;
    time_t          now;
    int             ch;
    int             busy;

    do {
        pth_nap( pth_time( 1, 0 ));
        now = time( NULL );
        busy = 0;
        for( ch = 1; ch <= EIBNETIP_MAXCONNECTIONS; ch++ ) {
            p = &mgmtPending[ch];
            if( !p->active ) continue;
            if( eibcon[ch].channelid == 0 || eibcon[ch].connectionid != p->connectionid ) {
                p->active = 0;                  // connection gone
                continue;
            }
            if( now >= p->deadline ) {
                if( !p->repeated ) {
                    logDebug( EIBNETIP_SERVER, "cEMI mgmt: no ack for sequence %d on channel %d - repeating", p->seq, ch );
                    p->repeated = 1;
                    p->deadline = now + DEVICE_CONFIGURATION_REQUEST_TIMEOUT;
                    mgmtSendPending( EIBNETIP_SERVER, ch );
                } else {
                    logDebug( EIBNETIP_SERVER, "cEMI mgmt: no ack for sequence %d on channel %d - dropped", p->seq, ch );
                    p->active = 0;
                    eibcon[ch].sequencecounter_sent++;
                    continue;
                }
            }
            busy = 1;
        }
    } while( busy );
    mgmtTimerRunning = 0;
    return( NULL );
}

/*
 * send cEMI .con to the client in a DEVICE_CONFIGURATION_REQUEST
 */
static void mgmtSend( void *system, uint8_t ch, uint8_t *cemi, int cemilen )
{
    MGMT_PENDING                        *p = &mgmtPending[ch];
    EIBNETIP_COMMON_CONNECTION_HEADER   *conn_head;
    pth_attr_t                          attr;

    if( p->active && p->connectionid == eibcon[ch].connectionid ) {
        // client sent a new request before acknowledging our last answer: consider that one done
        logDebug( system, "cEMI mgmt: sequence %d on channel %d superseded before ack", p->seq, ch );
        eibcon[ch].sequencecounter_sent++;
    }
    conn_head = (EIBNETIP_COMMON_CONNECTION_HEADER *) p->frame;
    conn_head->structlength     = sizeof( EIBNETIP_COMMON_CONNECTION_HEADER );
    conn_head->channelid        = eibcon[ch].channelid;
    conn_head->sequencecounter  = eibcon[ch].sequencecounter_sent;
    conn_head->status           = E_NO_ERROR;
    memcpy( &p->frame[sizeof( EIBNETIP_COMMON_CONNECTION_HEADER )], cemi, cemilen );
    p->len          = sizeof( EIBNETIP_COMMON_CONNECTION_HEADER ) + cemilen;
    p->seq          = eibcon[ch].sequencecounter_sent;
    p->connectionid = eibcon[ch].connectionid;
    p->repeated     = 0;
    p->deadline     = time( NULL ) + DEVICE_CONFIGURATION_REQUEST_TIMEOUT;
    p->active       = 1;
    mgmtSendPending( system, ch );

    if( !mgmtTimerRunning ) {
        attr = pth_attr_new();
        pth_attr_set( attr, PTH_ATTR_JOINABLE, FALSE );
        pth_attr_set( attr, PTH_ATTR_NAME, "EIBnetMgmtTimer" );
        if( pth_spawn( attr, mgmtTimer, NULL ) != NULL ) {
            mgmtTimerRunning = 1;
        } else {
            logDebug( system, "cEMI mgmt: cannot start repeat timer" );
        }
        pth_attr_destroy( attr );
    }
}

/*
 * client acknowledged one of our DEVICE_CONFIGURATION_REQUESTs
 */
static void mgmtServerAck( void *system, uint8_t connid, EIBNETIP_COMMON_CONNECTION_HEADER *conn_head )
{
    EIBNETIP_CONNECTION *conn = &eibcon[connid];
    MGMT_PENDING        *p = &mgmtPending[connid];

    if( conn->channelid == 0 || conn_head->channelid != conn->channelid ) {
        logDebug( system, "cEMI mgmt: ack for unknown channel %d - ignored", conn_head->channelid );
        return;
    }
    if( !p->active || p->connectionid != conn->connectionid || conn_head->sequencecounter != p->seq ) {
        logDebug( system, "cEMI mgmt: unexpected ack sequence %d on channel %d - ignored", conn_head->sequencecounter, connid );
        return;
    }
    if( conn_head->status != E_NO_ERROR ) {
        logDebug( system, "cEMI mgmt: ack with status 0x%02x on channel %d", conn_head->status, connid );
    }
    logDebug( system, "cEMI mgmt: ack sequence %d on channel %d", p->seq, connid );
    p->active = 0;
    conn->sequencecounter_sent++;
    conn->lastHeartBeat = time( NULL );
}

/*
 * DEVICE_CONFIGURATION_REQUEST from a client
 * sequence check: expected -> ack and process; previous (our ack was lost) -> ack again, do not process;
 * anything else -> discard without ack (03.08.03)
 */
static void mgmtServerRequest( void *system, uint8_t connid, uint8_t *rcvdata, uint16_t rcvdatalen )
{
    EIBNETIP_COMMON_CONNECTION_HEADER   ret_head;
    EIBNETIP_COMMON_CONNECTION_HEADER   *conn_head;
    EIBNETIP_CONNECTION                 *conn = &eibcon[connid];

    if( rcvdatalen < sizeof( EIBNETIP_HEADER ) + sizeof( EIBNETIP_COMMON_CONNECTION_HEADER ) + 1 ) {
        logDebug( system, "cEMI mgmt: request too short (%d bytes)", rcvdatalen );
        return;
    }
    conn_head = (EIBNETIP_COMMON_CONNECTION_HEADER *) &rcvdata[sizeof( EIBNETIP_HEADER )];
    if( conn->channelid == 0 || conn_head->channelid != conn->channelid ) {
        logDebug( system, "cEMI mgmt: request for unknown channel %d - ignored", conn_head->channelid );
        return;
    }
    if( conn_head->sequencecounter != conn->sequencecounter_rcv &&
        conn_head->sequencecounter != (uint8_t)(conn->sequencecounter_rcv -1) ) {
        logDebug( system, "cEMI mgmt: bad sequence counter 0x%02x, expected 0x%02x - discarded", conn_head->sequencecounter, conn->sequencecounter_rcv );
        return;
    }

    ret_head.structlength    = sizeof( EIBNETIP_COMMON_CONNECTION_HEADER );
    ret_head.channelid       = conn_head->channelid;
    ret_head.sequencecounter = conn_head->sequencecounter;
    ret_head.status          = E_NO_ERROR;
    eibNetIpSend( system, sock_eibserver, &conn->hpai, DEVICE_CONFIGURATION_ACK, (uint8_t *) &ret_head, sizeof( EIBNETIP_COMMON_CONNECTION_HEADER ));
    conn->lastHeartBeat = time( NULL );

    if( conn_head->sequencecounter != conn->sequencecounter_rcv ) {
        logDebug( system, "cEMI mgmt: repeated request %d acknowledged again, not processed", conn_head->sequencecounter );
        return;
    }
    conn->sequencecounter_rcv++;
    cEMI_Mgmt_Server( system, connid, &rcvdata[sizeof( EIBNETIP_HEADER )], rcvdatalen - sizeof( EIBNETIP_HEADER ));
}

/**
 * handle cEMI management requests (server only)
 * rcvdata starts with the connection header
 **/
static void cEMI_Mgmt_Server( void *system, uint8_t channelid, uint8_t *rcvdata, uint16_t rcvdatalen )
{
    uint8_t     *c;
    int         clen;
    uint8_t     reply[MGMT_MAX_CEMI];
    int         replylen;
    uint8_t     value[MGMT_MAX_VALUE];
    int         size;
    int         writable;
    uint16_t    iot;
    uint8_t     oi, pid, noe;
    uint16_t    six;
    uint8_t     error = 0;

    // on the client: do nothing
    if( system == EIBNETIP_CLIENT )
        return;

    if( rcvdatalen < 1 || rcvdata[0] > rcvdatalen ) return;
    c    = &rcvdata[rcvdata[0]];                    // skip connection header (structlength)
    clen = rcvdatalen - rcvdata[0];
    if( clen < 1 ) return;

    switch( c[0] ) {
        case M_PROP_READ_REQ:
        case M_PROP_WRITE_REQ:
            if( clen < 7 ) {
                logDebug( system, "cEMI mgmt: message 0x%02x too short (%d bytes) - ignored", c[0], clen );
                return;
            }
            iot = (c[1] << 8) | c[2];
            oi  = c[3];
            pid = c[4];
            noe = c[5] >> 4;
            six = ((c[5] & 0x0f) << 8) | c[6];
            size = mgmtProperty( iot, oi, pid, value, &writable );
            memcpy( &reply[1], &c[1], 6 );              // echo IOT, OI, PID, NoE, SIX
            replylen = 7;
            if( c[0] == M_PROP_READ_REQ ) {
                reply[0] = M_PROP_READ_CON;
                if( size == 0 ) {
                    error = CEMI_ERR_VOID_DP;
                } else if( six == 0 ) {
                    // element 0: current number of elements
                    reply[5] = (1 << 4) | (c[5] & 0x0f);
                    reply[replylen++] = 0x00;
                    reply[replylen++] = 0x01;
                } else if( noe == 0 || six + noe - 1 > 1 ) {
                    error = CEMI_ERR_INDEX_RANGE;
                } else {
                    memcpy( &reply[replylen], value, size );
                    replylen += size;
                }
            } else {
                reply[0] = M_PROP_WRITE_CON;
                if( size == 0 ) {
                    error = CEMI_ERR_VOID_DP;
                } else if( !writable ) {
                    error = CEMI_ERR_READ_ONLY;
                } else if( noe != 1 || six != 1 || clen != 7 + size ) {
                    error = CEMI_ERR_INDEX_RANGE;
                } else if( memcmp( &c[7], value, size ) != 0 ) {
                    error = CEMI_ERR_OUT_OF_RANGE;      // only the current value is accepted
                }
            }
            if( error != 0 ) {
                reply[5] = c[5] & 0x0f;                 // NoE = 0, SIX echoed
                reply[replylen++] = error;
            }
            logDebug( system, "cEMI mgmt: %s IOT %d OI %d PID %d NoE %d SIX %d -> %s 0x%02x", (c[0] == M_PROP_READ_REQ) ? "M_PropRead.req" : "M_PropWrite.req",
                      iot, oi, pid, noe, six, (error != 0) ? "error" : "ok", error );
            mgmtSend( system, channelid, reply, replylen );
            break;
        case M_RESET_REQ:
            logDebug( system, "cEMI mgmt: M_Reset.req ignored (nothing is reset)" );
            break;
        default:
            logDebug( system, "cEMI mgmt: unsupported message code 0x%02x - ignored", c[0] );
            break;
    }
}


/*!
 * \brief Return the next connection id
 *
 * Connection ids identify a KNXnet/IP server connection in the queue (originator, transport connection owner).
 * They are assigned consecutively; 0 is never used (no connection) and after a roll-over ids still in use
 * are skipped.
 * (Before 1.0.0 the roll-over path used a broken helper, eibGetUsedIds(); it was only reached after 2^32
 * connections.)
 *
 * \param       module                  identifies logger for calling module
 *
 * \return                              connection id
 */
uint32_t getConnectionId( void *module )
{
    static uint32_t lastconnection_id = 0;
    int             loop;
    int             in_use;

    do {
        if( ++lastconnection_id == 0 ) {
            lastconnection_id = 1;
        }
        in_use = FALSE;
        for( loop = 1; loop <= EIBNETIP_MAXCONNECTIONS; loop++ ) {
            if( eibcon[loop].channelid != 0 && eibcon[loop].connectionid == lastconnection_id ) {
                in_use = TRUE;
                break;
            }
        }
    } while( in_use );
    return( lastconnection_id );
}



/*!
 * \brief convert request to different type
 * 
 * \param   system                  pointer to module id, used for logging
 * \param   buf                     pointer to buffer containing request
 * \param   len                     length of buffer
 * \param   type                    new type of request
 * 
 * \return                          pointer to new buffer containing modified request
 */
unsigned char *eibNetModifyRequest( void *system, unsigned char *buf, uint16_t len, uint8_t type )
{
    unsigned char   *new;
    CEMIFRAME       *cemiframe;
    
    new = allocMemory( system, len, "Request modify" );
    memcpy( new, buf, len );
    // memset( new, '\0', sizeof( EIBNETIP_HEADER ) + sizeof( EIBNETIP_COMMON_CONNECTION_HEADER ));
    
    // create eibnet/ip tunneling request
    // format of request: eibnetip header, connection header, cemi frame, data
    // eibnetip header and connection header will be filled in by forwarder thread, just leave enough room
    // memory will be freed when queue entry has been forwarded to all recipients
    cemiframe = (CEMIFRAME *) &new[sizeof( EIBNETIP_HEADER ) + sizeof( EIBNETIP_COMMON_CONNECTION_HEADER )];
    cemiframe->saddr  = htons( clientcon[0].knxaddress );
    cemiframe->code   = type;
    cemiframe->ctrl |= EIB_CTRL_NONACK;
    
    return( new );
}
