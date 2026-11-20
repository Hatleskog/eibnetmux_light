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


#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <arpa/inet.h>

#include "include/pthcompat.h"

#include "eibnetmux.h"
#include "include/log.h"
#include "include/eibnetip_private.h"


#define THIS_MODULE NULL

/*
 * local functions
 */
static int      eibNetIpSendWithWait( void *system, EIBNETIP_CONNECTION *conn, int sock, EIBNETIP_HPAI *receiver, uint16_t service_type, uint8_t *senddata, uint16_t data_size );


/**
 * extract cemi data from eibnet/ip receive buffer, beginning at actual start of cemi part
 **/
void eibCemiExtract( CEMI_L_DATA_MESSAGE *cemi, uint8_t *rcvdata )
{
    cemi->mc = rcvdata[0];
    
    if( cemi->mc == L_DATA_REQ || cemi->mc == L_DATA_CON || cemi->mc == L_DATA_IND ) {
        cemi->addil = rcvdata[1];
        if( cemi->addil > 0 ) {
            cemi->addi = &rcvdata[2];
        }
        cemi->ctrl1   = rcvdata[2+ cemi->addil];
        cemi->ctrl2   = rcvdata[2+ cemi->addil +1];
        cemi->saddr   = (uint16_t)rcvdata[2+ cemi->addil +2];
        cemi->daddr   = (uint16_t)rcvdata[2+ cemi->addil +4];
        cemi->datal   = rcvdata[2+ cemi->addil +6];
        cemi->data    = &rcvdata[2+ cemi->addil +8]; // siemens ip router sends 00 before actual data
    }
}


/*
 * clear entry in connection table
 */
void eibNetClearConnection( EIBNETIP_CONNECTION *conn, int init )
{
    if( conn == NULL ) {
        return;
    }

    tcForgetOwner( NULL, conn->connectionid );     // its transport connections end with it (2.0.9)
    
    conn->connectionid         = 0;
    conn->channelid            = 0;
    conn->sequencecounter_rcv  = 0;
    conn->sequencecounter_sent = 0;
    conn->connectiontype       = 0;
    conn->connectioninfo       = 0;
    conn->lastHeartBeat        = 0;
    conn->status               = E_NO_ERROR;
    conn->knxaddress           = 0;
    memset( &conn->hpai, 0, sizeof( EIBNETIP_HPAI ));
    memset( &conn->hpaiControl, 0, sizeof( EIBNETIP_HPAI ));
    conn->connectSrcIp         = 0;
    conn->connectSrcPort       = 0;
    conn->loopback             = loopbackUndefined;
    conn->nextsend.tv_sec      = 0;
    conn->nextsend.tv_usec     = 0;
    conn->counter              = 0;
    conn->threadid             = 0;
    
    /*
    $$$ BUG: if eibNetIpSendWithWait() is waiting, the following will remove data from under its feet
    if( conn->mtxResponse  != 0 ) free( conn->mtxResponse );
    if( conn->condResponse != 0 ) free( conn->condResponse );
    conn->mtxResponse          = NULL;
    conn->condResponse         = NULL;
    */
    
    if( init != 0 ) {
        conn->mtxResponse      = NULL;
        conn->condResponse     = NULL;
    }
}


/*
 * setupSignalling
 * 
 * initialize mutex & condition variable to enable signalling receiption of acknowledgement
 */
void setupSignalling( void *system, uint8_t channelid )
{
    EIBNETIP_CONNECTION *contable;
    
    contable = (system == EIBNETIP_CLIENT) ? clientcon : eibcon;
    
    contable[channelid].mtxResponse  = allocMemory( system, sizeof( pth_mutex_t ), "Mutex" );
    contable[channelid].condResponse = allocMemory( system, sizeof( pth_cond_t ), "Conditional");
    
    pth_mutex_init( contable[channelid].mtxResponse );
    pth_cond_init( contable[channelid].condResponse );
}


/*
 * releaseSignalling
 * 
 * release memory allocated for signalling
 */
void releaseSignalling( void *system, uint8_t channelid )
{
    EIBNETIP_CONNECTION *contable;
    
    contable = (system == EIBNETIP_CLIENT) ? clientcon : eibcon;
    
    if( contable[channelid].mtxResponse != NULL ) free( contable[channelid].mtxResponse );
    if( contable[channelid].condResponse != NULL ) free( contable[channelid].condResponse );

    contable[channelid].mtxResponse = NULL;
    contable[channelid].condResponse = NULL;
}


/*
 * eibNetIpSendControl
 * 
 * send eibnet/ip frame over control connection
 */
int eibNetIpSendControl( void *system, EIBNETIP_CONNECTION *conn, EIBNETIP_HPAI *receiver, uint16_t service_type, uint8_t *senddata, uint16_t data_size )
{
    if( conn == NULL || conn->mtxResponse == NULL || conn->condResponse == NULL ) {
        eibNetIpSend( system, (system == EIBNETIP_SERVER) ? sock_eibserver : sock_eibclient_control, receiver, service_type, senddata, data_size );
        return( 0 );
    } else {
        return( eibNetIpSendWithWait( system, conn, (system == EIBNETIP_SERVER) ? sock_eibserver : sock_eibclient_control, receiver, service_type, senddata, data_size ));
    }
}


/*
 * eibNetIpSendData
 * 
 * send eibnet/ip frame over data connection (usually tunneling frames)
 */
int eibNetIpSendData( void *system, EIBNETIP_CONNECTION *conn, EIBNETIP_HPAI *receiver, uint16_t service_type, uint8_t *senddata, uint16_t data_size )
{
    if( conn == NULL || conn->mtxResponse == NULL || conn->condResponse == NULL ) {
        eibNetIpSend( system, (system == EIBNETIP_SERVER) ? sock_eibserver : sock_eibclient_data, receiver, service_type, senddata, data_size );
        return( 0 );
    } else {
        return( eibNetIpSendWithWait( system, conn, (system == EIBNETIP_SERVER) ? sock_eibserver : sock_eibclient_data, receiver, service_type, senddata, data_size ));
    }
}


/*
 * eibNetIpSend
 * 
 * sends EIBnet/IP packet to client or server
 * first adds appropriate header
 *
 * sends *senddata of length data_size (without eibnetip header size!!) with service type
 * service_type to endpoint receiver
 * according to protocol stated in HPAI either tcp or udp is used
 **/
void eibNetIpSend( void *module, int sock, EIBNETIP_HPAI *receiver, uint16_t service_type, uint8_t *senddata, uint16_t data_size )
{
    EIBNETIP_PACKET         *p;
    socklen_t               dest_len;
    struct sockaddr_in      dest;
    uint16_t                len;
    char                    *dump;
    char                    ip_text[BUFSIZE_IPADDR];
    
    // prepare EIBNET/IP packet
    len = HEADER_SIZE_10 + data_size;
    p = allocMemory( module, len, "Send request" );
    p->head.headersize  = HEADER_SIZE_10;
    p->head.version     = EIBNETIP_VERSION_10;
    p->head.servicetype = htons( service_type );
    p->head.totalsize   = htons( len );
    if( senddata != NULL && data_size > 0 ) {
        memcpy( &p->data, senddata, data_size );
    }

    switch( receiver->hostprotocol ) {
        case IPV4_UDP:
            // send UDP packet
            // UDPSendData( ( uint8_t *) &p, p.head.totalsize, &udph, &iph );
            bzero( (void *)&dest, sizeof( dest ));
            dest.sin_family = AF_INET;
            dest.sin_addr.s_addr = receiver->ip;
            dest.sin_port = receiver->port;
            dest_len = sizeof( dest );
            pth_sendto( sock, (void *)p, len, 0 /* flags */, (struct sockaddr *)&dest, dest_len );
            // log
            dump = hexdump( module, p, len );
            if( module == EIBNETIP_CLIENT ) {
                    logTraceClient( module, msgFrameSent, ip_addr( receiver->ip, ip_text ), ntohs( receiver->port ), dump );
            } else if( module == EIBNETIP_SERVER ) {
                    logTraceServer( module, msgFrameSent, ip_addr( receiver->ip, ip_text ), ntohs( receiver->port ), dump );
            }
            free( dump );
            break;
        case IPV4_TCP:
            logDebug( module, "TCP currently not supported..." );
            break;
        default:
            logDebug( module, "Unsupported hostprotocol:0x%02x", receiver->hostprotocol );
            break;  
    }
    free( p );
}


/*
 * eibNetIpSendWithWait
 * 
 * send request and wait for response
 */
static int eibNetIpSendWithWait( void *system, EIBNETIP_CONNECTION *conn, int sock, EIBNETIP_HPAI *receiver, uint16_t service_type, uint8_t *senddata, uint16_t data_size )
{
    pth_event_t     ev_wakeup;
    time_t          secs;
    uint8_t         retries;
    int             rc;
    
    rc = -1;
    for( retries = 0; retries < MAX_RESENDS; retries++ ) {
        secs = time( NULL ) + ACKNOWLEDGEMENT_TIMEOUT;
        ev_wakeup = pth_event( PTH_EVENT_TIME, pth_time( secs, 0 ));
        pth_mutex_acquire( conn->mtxResponse, FALSE, NULL );

        eibNetIpSend( system, sock, receiver, service_type, senddata, data_size );

        pth_cond_await( conn->condResponse, conn->mtxResponse, ev_wakeup );
        pth_mutex_release( conn->mtxResponse );
        
        if( pth_event_status( ev_wakeup ) != PTH_STATUS_OCCURRED ) {
            // ack received
            rc = 0;
            retries = MAX_RESENDS;
        }
        pth_event_free( ev_wakeup, PTH_FREE_ALL );
    }
                    
    return( rc );
}


/*
 * eibNetServerDistribute
 * 
 * tunneling request was received from eib
 * forward to all connected clients
 * acks are handled by normal receiver eibNetIpServer()
 */
void eibNetDistribute( void *system, EIBNETIP_QUEUE *pQueue, uint8_t connid )
{
    EIBNETIP_COMMON_CONNECTION_HEADER       *conn_head;
    EIBNETIP_HPAI                           hpai_client;
    unsigned char                           *request;
    int                                     length;
    EIBNETIP_CONNECTION                     *conn;
    
    // only send to active conncections
    if( system == EIBNETIP_SERVER ) {
        conn = &eibcon[connid];
        if( eibcon[connid].channelid == 0 ) {
            pQueue->pending_eibnet &= ~(1 << connid);
            return;
        }
    } else {
        conn = &clientcon[connid];
        if( clientcon[connid].channelid == 0 ) {
            pQueue->pending_client &= ~(1 << connid);
            return;
        }
    }
    
    // prepare request packet
    length = pQueue->len - sizeof( EIBNETIP_HEADER );
    request = allocMemory( system, length, "Req distribute" );
    conn_head = (EIBNETIP_COMMON_CONNECTION_HEADER *) request;
    conn_head->structlength    = sizeof( EIBNETIP_COMMON_CONNECTION_HEADER );
    conn_head->channelid       = conn->channelid;
    conn_head->sequencecounter = conn->sequencecounter_sent;
    conn_head->status          = E_NO_ERROR;

    // add tunnel data to request packet
    memcpy( &request[sizeof( EIBNETIP_COMMON_CONNECTION_HEADER )],
            &pQueue->data[sizeof( EIBNETIP_HEADER ) + sizeof( EIBNETIP_COMMON_CONNECTION_HEADER )],
            length - sizeof( EIBNETIP_COMMON_CONNECTION_HEADER ));
    
    // prepare receiver information
    hpai_client.structlength = sizeof( EIBNETIP_HPAI );
    hpai_client.hostprotocol = conn->hpai.hostprotocol;
    hpai_client.ip           = conn->hpai.ip;
    hpai_client.port         = conn->hpai.port;
    
    // finally, send tunneling request without waiting for any response
    // statsTotalSent++;
    if( system == EIBNETIP_SERVER ) {
        eibNetIpSend( EIBNETIP_SERVER, sock_eibserver, &hpai_client, TUNNELLING_REQUEST, request, length );
    } else {
        eibNetIpSend( EIBNETIP_CLIENT, sock_eibclient_data, &conn->hpai, TUNNELLING_REQUEST, request, length );
    }

    free( request );
}


/*
 * transport connection ownership (2.0.9, refined in 2.0.10)
 *
 * All local clients (EIBnet/IP server connections, socket server passthrough connections) share one individual
 * address on the bus: the address of eibnetmux's tunnel to the interface. A KNX transport connection (T_Connect,
 * T_Data_Connected, T_ACK/T_NAK, T_Disconnect; KNX 03.03.04) that one client (ETS) opens to device D was copied to
 * all other clients, and the device's answers to the tunnel address went to everyone. A client that did not open
 * the connection (Calimero/openHAB) answered with T_Disconnect to D (or to the tunnel address), so D dropped ETS's
 * connection ("device could not be found", "authentication failed").
 *
 * Rules:
 * - a client's T_Connect to a free D makes it the owner of D; a T_Connect from the owner itself renews it
 * - a T_Connect to D from another client while D has an owner is not forwarded: that client gets a positive
 *   L_DATA_CON and, right away, a T_Disconnect from D to the tunnel address - what D itself would answer, as a
 *   device holds one transport connection at a time (2.0.10; until 2.0.9 the T_Connect took over D)
 * - connection-oriented frames from a client are forwarded to the bus but no longer copied (L_DATA_IND) to the
 *   other local clients; other frames to D from a client that is not the owner while D has one are not forwarded;
 *   connection-oriented frames to the tunnel address itself are not forwarded (the sender still gets its L_DATA_CON)
 * - connection-oriented frames from D to the tunnel address go only to the owner of D (all clients without owner)
 * - the owner is forgotten on T_Disconnect from the owner or from D, when the owner's connection closes, or after
 *   TC_OWNER_TIMEOUT ms without traffic in either direction: 6 s, the transport layer connection timeout after
 *   which D itself closes the connection (2.0.10; 15 s until 2.0.9)
 * - the table grows as needed (2.0.10; 32 entries until 2.0.9); it never holds more than one entry per device
 * - rejected and dropped frames are logged as warnings, at most TC_WARN_BURST per TC_WARN_WINDOW (2.0.10)
 * Group, broadcast and connectionless individual frames are not affected.
 */
#define TC_TABLE_INITIAL    16
#define TC_WARN_BURST       10              // warnings per window ...
#define TC_WARN_WINDOW      60000           // ... of 60 s, then one summary line

typedef struct {
    uint16_t    device;                     // individual address of the remote device (host order)
    uint32_t    owner;                      // connection id of the local client that opened the connection, 0 = free
    uint64_t    last;                       // last frame of this transport connection (ms, CLOCK_MONOTONIC)
} TC_OWNER;

static TC_OWNER     *tcOwners = NULL;
static int          tcOwnerEntries = 0;
static uint64_t     tcWarnStart = 0;
static int          tcWarnCount = 0;
static unsigned long tcWarnSuppressed = 0;

static uint64_t tcNow( void )
{
    struct timespec ts;

    clock_gettime( CLOCK_MONOTONIC, &ts );
    return( (uint64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000 );
}

/* warning with rate limit: a misbehaving client must not flood the log */
static void tcWarn( void *module, const char *fmt, ... ) __attribute__((format(printf, 2, 3)));
static void tcWarn( void *module, const char *fmt, ... )
{
    char        text[256];
    va_list     ap;
    uint64_t    now = tcNow();

    if( tcWarnStart == 0 || now - tcWarnStart >= TC_WARN_WINDOW ) {
        if( tcWarnSuppressed > 0 ) {
            snprintf( text, sizeof( text ), "%lu further rejected/dropped frames not logged in the last %d s",
                      tcWarnSuppressed, TC_WARN_WINDOW / 1000 );
            logWarning( module, msgTransportConnection, text );
        }
        tcWarnStart = now;
        tcWarnCount = 0;
        tcWarnSuppressed = 0;
    }
    if( tcWarnCount >= TC_WARN_BURST ) {
        tcWarnSuppressed++;
        return;
    }
    tcWarnCount++;
    va_start( ap, fmt );
    vsnprintf( text, sizeof( text ), fmt, ap );
    va_end( ap );
    logWarning( module, msgTransportConnection, text );
}

static int tcConnectionOriented( CEMIFRAME *cemi, int cemilen )
{
    if( cemilen < 10 || cemi->zero != 0 ) {
        return( 0 );                        // too short or additional info present: leave unchanged
    }
    if( cemi->ntwrk & EIB_DAF_GROUP ) {
        return( 0 );                        // group / broadcast
    }
    // TPCI bit 7: control (T_Connect 0x80, T_Disconnect 0x81, T_ACK 0xc2, T_NAK 0xc3), bit 6: numbered (T_Data_Connected)
    return( (cemi->tpci & 0xc0) != 0 );
}

static const char *tcName( uint8_t tpci )
{
    if( (tpci & 0xc0) == 0x40 ) return( "T_Data_Connected" );
    switch( tpci & 0xc3 ) {
        case 0x80:  return( "T_Connect" );
        case 0x81:  return( "T_Disconnect" );
        case 0xc2:  return( "T_ACK" );
        case 0xc3:  return( "T_NAK" );
    }
    return( "T_Control" );
}

#define TC_IS_CONNECT(t)        (((t) & 0xc3) == 0x80)
#define TC_IS_DISCONNECT(t)     (((t) & 0xc3) == 0x81)
#define TC_ADDR(a)              ((a) >> 12), (((a) >> 8) & 0x0f), ((a) & 0xff)

/* owner entry of device (NULL: none); forgets expired owners */
static TC_OWNER *tcFind( void *module, uint16_t device, uint64_t now )
{
    TC_OWNER    *found = NULL;
    int         loop;

    for( loop = 0; loop < tcOwnerEntries; loop++ ) {
        if( tcOwners[loop].owner == 0 ) {
            continue;
        }
        if( now - tcOwners[loop].last >= TC_OWNER_TIMEOUT ) {
            logDebug( module, "Transport connection owner of %d.%d.%d (connection %d) expired", TC_ADDR( tcOwners[loop].device ), tcOwners[loop].owner );
            tcOwners[loop].owner = 0;
        } else if( tcOwners[loop].device == device ) {
            found = &tcOwners[loop];
        }
    }
    return( found );
}

/* free entry, the table grows as needed (NULL: out of memory) */
static TC_OWNER *tcNewEntry( void *module )
{
    TC_OWNER    *table;
    int         loop;
    int         size;

    for( loop = 0; loop < tcOwnerEntries; loop++ ) {
        if( tcOwners[loop].owner == 0 ) {
            return( &tcOwners[loop] );
        }
    }
    size = (tcOwnerEntries == 0) ? TC_TABLE_INITIAL : tcOwnerEntries * 2;
    table = realloc( tcOwners, size * sizeof( TC_OWNER ));
    if( table == NULL ) {
        logWarning( module, msgTransportConnection, "out of memory - transport connection not tracked" );
        return( NULL );
    }
    memset( &table[tcOwnerEntries], 0, (size - tcOwnerEntries) * sizeof( TC_OWNER ));
    tcOwners = table;
    loop = tcOwnerEntries;
    tcOwnerEntries = size;
    logDebug( module, "Transport connection table: %d entries", size );
    return( &tcOwners[loop] );
}

/*
 * connection-oriented frame from local client 'connectionid' to the bus
 * returns TC_UNCHANGED, TC_FORWARD, TC_DROP or TC_REJECT
 */
int tcOutgoing( void *module, uint32_t connectionid, CEMIFRAME *cemi, int cemilen )
{
    TC_OWNER    *entry;
    uint16_t    device;
    uint64_t    now;

    if( !tcConnectionOriented( cemi, cemilen )) {
        return( TC_UNCHANGED );
    }
    device = ntohs( cemi->daddr );
    if( device == clientcon[0].knxaddress ) {
        logDebug( module, "Connection %d: %s to the tunnel address %d.%d.%d dropped", connectionid, tcName( cemi->tpci ), TC_ADDR( device ));
        tcWarn( module, "connection %d: %s to the tunnel address %d.%d.%d dropped", connectionid, tcName( cemi->tpci ), TC_ADDR( device ));
        return( TC_DROP );
    }
    now = tcNow();
    entry = tcFind( module, device, now );
    if( TC_IS_CONNECT( cemi->tpci )) {
        if( entry != NULL && entry->owner != connectionid ) {
            logDebug( module, "Connection %d: T_Connect to %d.%d.%d rejected - transport connection belongs to connection %d", connectionid, TC_ADDR( device ), entry->owner );
            tcWarn( module, "connection %d: T_Connect to %d.%d.%d rejected with T_Disconnect - device busy with connection %d", connectionid, TC_ADDR( device ), entry->owner );
            return( TC_REJECT );
        }
        if( entry == NULL ) {
            entry = tcNewEntry( module );
            if( entry == NULL ) {
                return( TC_FORWARD );
            }
        }
        entry->device = device;
        entry->owner  = connectionid;
        entry->last   = now;
        logDebug( module, "Connection %d: T_Connect to %d.%d.%d - transport connection owner", connectionid, TC_ADDR( device ));
        return( TC_FORWARD );
    }
    if( entry != NULL && entry->owner != connectionid ) {
        logDebug( module, "Connection %d: %s to %d.%d.%d dropped - transport connection belongs to connection %d", connectionid, tcName( cemi->tpci ), TC_ADDR( device ), entry->owner );
        tcWarn( module, "connection %d: %s to %d.%d.%d dropped - transport connection belongs to connection %d", connectionid, tcName( cemi->tpci ), TC_ADDR( device ), entry->owner );
        return( TC_DROP );
    }
    if( entry != NULL ) {
        entry->last = now;
        if( TC_IS_DISCONNECT( cemi->tpci )) {
            entry->owner = 0;
            logDebug( module, "Connection %d: T_Disconnect to %d.%d.%d - transport connection closed", connectionid, TC_ADDR( device ));
        }
    }
    return( TC_FORWARD );
}

/*
 * answer to a rejected T_Connect (2.0.10): T_Disconnect from the device to the tunnel address, as L_DATA_IND
 * request: queue buffer (EIBnet/IP header, connection header, cEMI) of the T_Connect; returns a new buffer of len bytes
 */
unsigned char *tcRejectFrame( void *module, unsigned char *request, int len )
{
    unsigned char   *buf;
    CEMIFRAME       *cemi;
    uint16_t        device;

    buf = eibNetModifyRequest( module, request, len, L_DATA_IND );
    cemi = (CEMIFRAME *) &buf[sizeof( EIBNETIP_HEADER ) + sizeof( EIBNETIP_COMMON_CONNECTION_HEADER )];
    device = cemi->daddr;                                       // network order
    cemi->saddr  = device;
    cemi->daddr  = htons( clientcon[0].knxaddress );
    cemi->ntwrk  = EIB_DAF_PHYSICAL | 0x60;                     // individual, hop count 6
    cemi->length = 0;
    cemi->tpci   = 0x81;                                        // T_Disconnect
    return( buf );
}

/*
 * frame from the bus (L_DATA_IND from the interface)
 * returns the connection id of the only local client that may get it, 0 = all (as before)
 */
uint32_t tcIncoming( void *module, CEMIFRAME *cemi, int cemilen )
{
    TC_OWNER    *entry;
    uint16_t    device;
    uint32_t    owner;
    uint64_t    now;

    if( !tcConnectionOriented( cemi, cemilen ) || ntohs( cemi->daddr ) != clientcon[0].knxaddress ) {
        return( 0 );
    }
    device = ntohs( cemi->saddr );
    now = tcNow();
    entry = tcFind( module, device, now );
    if( entry == NULL ) {
        return( 0 );
    }
    owner = entry->owner;
    entry->last = now;
    if( TC_IS_DISCONNECT( cemi->tpci )) {
        entry->owner = 0;
        logDebug( module, "T_Disconnect from %d.%d.%d - transport connection of connection %d closed", TC_ADDR( device ), owner );
    } else {
        logDebug( module, "%s from %d.%d.%d only to connection %d", tcName( cemi->tpci ), TC_ADDR( device ), owner );
    }
    return( owner );
}

/*
 * local client connection closed
 */
void tcForgetOwner( void *module, uint32_t connectionid )
{
    int         loop;

    if( connectionid == 0 ) {
        return;
    }
    for( loop = 0; loop < tcOwnerEntries; loop++ ) {
        if( tcOwners[loop].owner == connectionid ) {
            tcOwners[loop].owner = 0;
        }
    }
}
