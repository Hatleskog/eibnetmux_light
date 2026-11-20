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

#ifdef HAVE_CONFIG_H
#include "config.h"
#endif

#include <stdlib.h>

#include "eibnetmux.h"
#include "include/log.h"
#include "include/eibnetip_private.h"

#define THIS_MODULE NULL

/*
 * local variables
 */
static EIBNETIP_QUEUE   *queueHead;
static EIBNETIP_QUEUE   *queueTail;
static connmask_t       eibnetMaskUnused;
static clientmask_t     clientMaskUnused;
static uint32_t         queueRequestNumber;
static pth_mutex_t      mtxQueueMgmt;                               // serialize queue modifications

/*
 * forwarder wake-ups (2.0.10)
 * Until 2.0.9 the EIBnet/IP server forwarder, the socket server forwarder and the EIBD forwarder all waited on
 * condQueueServer. A notification only wakes threads that are waiting at that moment: one sent while a forwarder
 * was walking the queue, writing a log line or waiting for a mutex was lost, and one forwarder could consume the
 * wake-up meant for another. The entry then waited for the next timed wake-up (resend timer, up to 5 s, or 15 s).
 * Now every forwarder has its own condition and a sticky 'pending' flag. queueNotify() sets the flag under
 * mtxQueueWakeup and signals; queueWait() checks the flag under the same mutex before it waits and clears it, so a
 * notification sent at any time makes the next queueWait() return at once.
 */
#define QUEUE_WAKEUP_MODULES    4                                   // client, server, socket, EIBD (bit 0..3)
static struct {
    pth_cond_t      cond;
    int             pending;
} queueWakeup[QUEUE_WAKEUP_MODULES];
static pth_mutex_t      mtxQueueWakeup;


/*
 * local functions
 */


/*!
 * \brief initialise queueing system
 */
void queueInit( void )
{
    int     loop;
    
    // set bitmask for all possible eibnet/ip client connections
    clientMaskUnused = 0;
    for( loop = EIBNETIP_MAXCLIENTS; loop < sizeof( clientmask_t ) * 8; loop++ ) {
        clientMaskUnused |= (1 << loop);
    }
    clientMaskUnused = ~clientMaskUnused;
    
    // set bitmask for all possible eibnet/ip server connections
    eibnetMaskUnused = 0;
    for( loop = EIBNETIP_MAXCONNECTIONS +1; loop < sizeof( connmask_t ) * 8; loop++ ) {
        eibnetMaskUnused |= (1 << loop);
    }
    eibnetMaskUnused = ~eibnetMaskUnused;
    
    // initialise queue
    queueHead = NULL;
    queueTail = NULL;
    queueRequestNumber = 1;
    pth_mutex_init( &mtxQueueMgmt );
    
    // forwarder wake-ups (2.0.10)
    pth_mutex_init( &mtxQueueWakeup );
    for( loop = 0; loop < QUEUE_WAKEUP_MODULES; loop++ ) {
        pth_cond_init( &queueWakeup[loop].cond );
        queueWakeup[loop].pending = FALSE;
    }
}


/*!
 * \brief wake up forwarder threads (2.0.10)
 * 
 * \param   modules                 bitmask of queueModuleClient/Server/Socket/EIBD
 */
void queueNotify( unsigned int modules )
{
    int     loop;
    
    pth_mutex_acquire( &mtxQueueWakeup, FALSE, NULL );
    for( loop = 0; loop < QUEUE_WAKEUP_MODULES; loop++ ) {
        if( modules & (1 << loop) ) {
            queueWakeup[loop].pending = TRUE;
            pth_cond_notify( &queueWakeup[loop].cond, TRUE );
        }
    }
    pth_mutex_release( &mtxQueueWakeup );
}


/*!
 * \brief forwarder thread: wait for queueNotify() or the event (2.0.10)
 * returns at once if there was a notification since the last call
 * 
 * \param   module                  one of queueModuleClient/Server/Socket/EIBD
 * \param   ev                      time-out event (may be NULL)
 * 
 * \return                          TRUE if notified, FALSE on time-out
 */
int queueWait( unsigned int module, pth_event_t ev )
{
    int     idx;
    int     notified;
    
    for( idx = 0; idx < QUEUE_WAKEUP_MODULES && module != (1u << idx); idx++ ) ;
    if( idx >= QUEUE_WAKEUP_MODULES ) {
        return( FALSE );
    }
    pth_mutex_acquire( &mtxQueueWakeup, FALSE, NULL );
    if( queueWakeup[idx].pending == FALSE ) {
        pth_cond_await( &queueWakeup[idx].cond, &mtxQueueWakeup, ev );
    }
    notified = queueWakeup[idx].pending;
    queueWakeup[idx].pending = FALSE;
    pth_mutex_release( &mtxQueueWakeup );
    return( notified );
}


/*!
 * \brief get head of queue
 * 
 * \param   module                  logger for log message
 * \param   type                    type of queue entry to get
 * 
 * \return                          pointer to head of queue
 */
EIBNETIP_QUEUE *queueGetHead( void *module, eQueueType type  )
{
    return( queueGetNext( module, NULL, type ));
}


/*!
 * \brief get next item of queue and mark it as active
 * 
 * \param   module                  logger for log message
 * \param   pQueue                  current queue item
 * \param   type                    type of queue entry to get
 * 
 * \return                          pointer to next item of queue, head if pQueue == NULL
 */
EIBNETIP_QUEUE *queueGetNext( void *module, EIBNETIP_QUEUE *pQueue, eQueueType type )
{
    pth_mutex_acquire( &mtxQueueMgmt, FALSE, NULL );
    if( pQueue == NULL ) {
        pQueue = queueHead;
    } else {
        pQueue->active--;
        pQueue = pQueue->next;
    }
    for( ; pQueue != NULL; pQueue = pQueue->next ) {
        if( pQueue->pending_channels & type ) {
            break;
        }
    }
    if( pQueue != NULL ) {
        pQueue->active++;
        logDebug( module, "Next queue entry %d: active count %d", pQueue->nr, pQueue->active );
    }
    pth_mutex_release( &mtxQueueMgmt );
    
    return( pQueue );
}


/*!
 * \brief mark queue entry as no longer active
 * 
 * \param   pQueue                  current queue item
 * 
 * \return                          -
 */
void queueItemInactive( void *module, EIBNETIP_QUEUE *pQueue )
{
    pth_mutex_acquire( &mtxQueueMgmt, FALSE, NULL );
    if( pQueue != NULL ) {
        pQueue->active--;
        logDebug( module, "Set queue entry %d inactive: active count %d", pQueue->nr, pQueue->active );
    }
    pth_mutex_release( &mtxQueueMgmt );
}


/*!
 * \brief count number of entries on queue
 * 
 * \param       type                type of queue entries to count 
 * \param       param               parameter required for some types
 * 
 * \return                          count
 */
int queueCount( eQueueType type, unsigned int param )
{
    EIBNETIP_QUEUE      *pQueue;
    int                 count;
    int                 orig_mask;
    
    count = 0;
    for( pQueue = queueHead; pQueue != NULL; pQueue = pQueue->next ) {
        // count entry only once, no matter how many matches we find
        if( (type & queueModuleClient) && (pQueue->pending_client > 0) ) {
            count++;
        } else if( type & queueModuleServer ) {
            if( (param == 0) && (pQueue->pending_eibnet > 0) ) {
                count++;
            } else {
                orig_mask = (1 << param);
                if( pQueue->pending_eibnet & orig_mask ) {
                    count++;
                }
            }
        } else if( (type & queueModuleSocket) && (pQueue->pending_channels & queueModuleSocket) ) {
            count++;
        } else if( (type & queueModuleEIBD) && (pQueue->pending_channels & queueModuleEIBD) ) {
            count++;
        }
    }
    
    return( count );
}


/*!
 * \brief mark queue entry as done
 * 
 * \param       module              logger for log message
 * \param       pQueue              queue entry to mark
 * \param       type                type of queue entry to mark done 
 * 
 * \return                          pointer to next queue entry to work on
 */
EIBNETIP_QUEUE * queueMarkDone( void *module, EIBNETIP_QUEUE *pQueue, eQueueType type )
{
    EIBNETIP_QUEUE  *retval;
    
    if( pQueue == NULL ) {
        logDebug( module, "Invalid queue item (NULL)" );
        return( NULL );
    }
    
    pQueue->pending_channels &= ~type;
    logDebug( module, "Marked request %d done: channels = %02x, client = %02x, eibnet = %02x, active=%d",
              pQueue->nr, pQueue->pending_channels, pQueue->pending_client, pQueue->pending_eibnet, pQueue->active );
    
    if( pQueue->pending_channels == 0 && pQueue->active <= 1 ) {
        retval = queueRemoveRequest( module, pQueue, type );
    } else {
        retval = queueGetNext( module, pQueue, type );
    }
    
    if( retval != NULL ) {
        logDebug( module, "Next request is %d: channels = %02x, client = %02x, eibnet = %02x, active=%d",
                  retval->nr, retval->pending_channels, retval->pending_client, retval->pending_eibnet, retval->active );
    } else {
        logDebug( module, "No next request" );
    }
    return( retval );
}


/*!
 * \brief remove first element of queue and release associated memory
 * 
 * \long This code assumes that only the first queue entry can ever be removed.
 * The reasoning goes like this: As all threads handle the queue entries in order,
 * the first one completed by all threads must be the first entry. Obviously,
 * at that time, other entries may already have been completed by one or the other
 * thread and marked accordingly. However, they cannot be completed unless all
 * previous entries have been completed, too, and consequently removed from the queue.
 * 
 * \param       module              logger for log message
 * \param       pQueue              queue entry to remove
 * \param       type                type of next queue entry to return
 * 
 * \return                          pointer to new first queue entry
 */
EIBNETIP_QUEUE * queueRemoveRequest( void *module, EIBNETIP_QUEUE *pQueue, eQueueType type )
{
    EIBNETIP_QUEUE  *nextEntry;
    
    if( pQueue == NULL ) {
        logDebug( module, "Invalid queue item (NULL)" );
        return( NULL );
    }
    if( queueHead == NULL ) {
        logDebug( module, "Trying to remove entry from empty queue - simply release its memory" );
        if( pQueue->data != NULL ) free( pQueue->data );
        free( pQueue );
        return( NULL );
    }
    logDebug( module, "Tunneling request done - remove %d from queue: channels = %02x, client = %02x, eibnet = %02x",
              pQueue->nr, pQueue->pending_channels, pQueue->pending_client, pQueue->pending_eibnet );
    
    // remove entry from queue
    nextEntry = NULL;
    pth_mutex_acquire( &mtxQueueMgmt, FALSE, NULL );
    if( pQueue->next != NULL ) {
        pQueue->next->prev = pQueue->prev;
        nextEntry = queueGetNext( module, pQueue, type );
    } else {
        queueTail = pQueue->prev;
    }
    if( pQueue->prev != NULL ) {
        pQueue->prev->next = pQueue->next;
    } else {
        queueHead = pQueue->next;
    }
    if( queueHead == NULL ) {
        queueTail = NULL;
        nextEntry = NULL;
    }
    pth_mutex_release( &mtxQueueMgmt );
    if( pQueue->data != NULL ) free( pQueue->data );
    free( pQueue );
    
    return( nextEntry );
}


/*!
 * \brief add request to forwarding queue
 * 
 * \long The EIBnet/IP client and all servers work on the same queue.
 * They retrieve all entries and forward them to their respective gateways or clients.
 * Three bitmasks mark if an entry has already been forwarded to a specific connection.
 * These bitmasks are set according to the destination types.
 * 
 * \param   module                  id of calling module, used for logging
 * \param   buf                     payload
 * \param   len                     length of payload
 * \param   type                    type (clients, all servers, originator only, servers without originator)
 * \param   originator              connection id of originator, used for some destination types
 */
void queueAddRequest( void *module, unsigned char *buf, int len, eQueueType type, unsigned int originator )
{
    queueAddRequestOwner( module, buf, len, type, originator, 0 );
}

/*
 * as queueAddRequest(), but owner != 0 (connection id, see tcIncoming()) restricts delivery to the local
 * servers' connections to that connection (2.0.9): EIBnet/IP server connections other than the owner are not
 * marked pending, the socket server only passes it to the owner (tc_owner)
 */
static void queueAdd( void *module, unsigned char *buf, int len, eQueueType type, unsigned int originator, uint32_t owner, uint8_t local );

void queueAddRequestOwner( void *module, unsigned char *buf, int len, eQueueType type, unsigned int originator, uint32_t owner )
{
    queueAdd( module, buf, len, type, originator, owner, 0 );
}

/*
 * as queueAddRequestOwner(), for a frame generated by eibnetmux itself (2.0.10: T_Disconnect for a rejected
 * T_Connect): it never was on the bus, so socket bus monitors do not get it either, only connection 'owner'
 */
void queueAddRequestLocal( void *module, unsigned char *buf, int len, eQueueType type, unsigned int originator, uint32_t owner )
{
    queueAdd( module, buf, len, type, originator, owner, 1 );
}

static void queueAdd( void *module, unsigned char *buf, int len, eQueueType type, unsigned int originator, uint32_t owner, uint8_t local )
{
    EIBNETIP_QUEUE  *pQueue;
    connmask_t      pending_eibnet = 0;
    clientmask_t    pending_client = 0;
    uint32_t        pending_channels = 0;
    uint32_t        exclude_socket = 0;
    uint32_t        exclude_EIBD = 0;
    
    // set pending bitmasks according to type
    if( type & queueTypeClients ) {
        pending_channels |= queueModuleClient;
        
        // set all bits of pending_client
        pending_client--;
        pending_client &= clientMaskUnused;
    }
    if( type & queueTypeServers ) {
        if( config.servers & SERVER_EIBNET ) {
            pending_channels |= queueModuleServer;
            
            // set all bits of pending_eibnet
            pending_eibnet--;
            pending_eibnet &= eibnetMaskUnused;
            pending_eibnet &= 0xfe;
            
            // remove originator if required
            if( type & queueTypeExcludeEibnet) {
                pending_eibnet &= ~(1 << originator);
            }
        }
        if( config.servers & SERVER_EIBD ) {
            // eibd server is running
            pending_channels |= queueModuleEIBD;
            
            // exclude originator if required
            if( type & queueTypeExcludeEIBD ) {
                exclude_EIBD = originator;
            }
        }
    }
    if( type & queueTypeOriginator ) {
        if( config.servers & SERVER_EIBNET ) {
            pending_channels |= queueModuleServer;
            pending_eibnet |= (1 << originator);
        }
    }
    
    // transport connection owner: only this connection gets the frame (2.0.9)
    if( owner != 0 && (pending_channels & queueModuleServer) ) {
        connmask_t  mask = 0;
        int         ch;

        for( ch = 1; ch <= EIBNETIP_MAXCONNECTIONS; ch++ ) {
            if( eibcon[ch].channelid != 0 && eibcon[ch].connectionid == owner ) {
                mask = ((connmask_t)1 << ch);
            }
        }
        pending_eibnet &= mask;
        if( pending_eibnet == 0 ) {
            pending_channels &= ~queueModuleServer;
        }
    }

    // don't add to queue if it won't be forwarded anyway
    if( pending_client == 0 && pending_eibnet == 0 && pending_channels == 0 ) {
        logDebug( module, "No connections to forward request to - don't add it to queue" );
        free( buf );
        return;
    }
    
    // create new queue entry
    pQueue = allocMemory( module, sizeof( EIBNETIP_QUEUE ), "Queue entry" );
    pQueue->nr               = queueRequestNumber++;
    pQueue->next             = NULL;
    pQueue->data             = buf;
    pQueue->len              = len;
    pQueue->active           = 0;
    pQueue->pending_client   = pending_client;
    pQueue->pending_eibnet   = pending_eibnet;
    pQueue->pending_channels = pending_channels;
    pQueue->exclude_socket   = exclude_socket;
    pQueue->exclude_EIBD     = exclude_EIBD;
    pQueue->tc_owner         = owner;
    pQueue->tc_local         = local;
    
    // append entry to queue
    pth_mutex_acquire( &mtxQueueMgmt, FALSE, NULL );
    if( queueHead == NULL ) {
        queueHead = pQueue;
        pQueue->prev = NULL;
    } else {
        pQueue->prev = queueTail;
        queueTail->next = pQueue;
    }
    queueTail = pQueue;
    pth_mutex_release( &mtxQueueMgmt );
    logDebug( module, "Add tunneling request %d to queue: channels = %02x, client = %02x, eibnet = %02x, socket=%02x, EIBD=%02x",
              pQueue->nr, pending_channels, pending_client, pending_eibnet, exclude_socket, exclude_EIBD );
}
