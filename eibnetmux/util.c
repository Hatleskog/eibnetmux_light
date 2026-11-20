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

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>
#include <arpa/inet.h>

#include "include/pthcompat.h"

#include "eibnetmux.h"
#include "include/log.h"
#include "include/util_private.h"


/*
 * memory management
 */
#ifdef WITH_MEMORY
static sMemoryBlock     *memblockHead = NULL;
static sMemoryBlock     *memblockTail = NULL;

void *allocMemory( void *module, size_t size, char *description )
{
    char            *ptr;
    sMemoryBlock    *block;
    
    block = malloc( size + sizeof( sMemoryBlock ));
    if( block == NULL ) {
        logFatal( module, msgMemory );
        Shutdown();
    }
    
    // init control block
    block->module = module;
    block->size = size;
    strncpy( block->description, description, sizeof( block->description ) -1 );
    block->description[15] = '\0';
    gettimeofday( &block->timestamp, NULL );
    strcpy( block->magic, BLOCK_MAGIC );
    block->next = NULL;
    if( memblockHead == NULL ) {
        memblockHead = block;
        block->prev = NULL;
    } else {
        block->prev = memblockTail;
        memblockTail->next = block;
    }
    memblockTail = block;
    
    // get pointer to data area
    ptr = (char *)block;
    ptr += sizeof( sMemoryBlock );
    logMemory( module, "Alloc: %08x / %d bytes", ptr, size );
    return( (void *)ptr );
}

void *reallocMemory( void *module, void *org, size_t size )
{
    char            *ptr;
    sMemoryBlock    *block;
    
    ptr = (char *)org;
    ptr -= sizeof( sMemoryBlock );
    block = (sMemoryBlock *)ptr;
    
    block = realloc( block, size + sizeof( sMemoryBlock ));
    if( block == NULL ) {
        logFatal( module, msgMemory );
        Shutdown();
    }
    
    // init control block
    block->size = size;
    gettimeofday( &block->timestamp, NULL );
    
    // get pointer to data area
    ptr = (char *)block;
    ptr += sizeof( sMemoryBlock );
    logMemory( module, "Re-alloc: %08x / %d bytes", ptr, size );
    return( (void *)ptr );
}


void freeMemory( void *module, void *mem )
{
    sMemoryBlock    *block;
    sMemoryBlock    *nextEntry;
    char            *ptr;
    
    // get pointer to memory block
    ptr = (char *)mem;
    ptr -= sizeof( sMemoryBlock );
    block = (sMemoryBlock *)ptr;
    
    if( strcmp( block->magic, BLOCK_MAGIC ) != 0 ) {
        /*
         * could be buffer-overflow but most probably was allocated by a system library
         */
        logMemory( logModuleMain, "Free @ %08x", mem );
        free( mem );
        return;
    }
    if( module == NULL ) {
        module = block->module;
    }
    
    if( block->next != NULL ) {
        block->next->prev = block->prev;
        nextEntry = block->next;
    } else {
        memblockTail = block->prev;
    }
    if( block->prev != NULL ) {
        block->prev->next = block->next;
    } else {
        memblockHead = block->next;
    }
    if( memblockHead == NULL ) {
        memblockTail = NULL;
    }
    
    logMemory( module, "Free: %08x / %d bytes - %s", mem, block->size, block->description );
    free( block );
}


void dumpMemory( void *module )
{
    sMemoryBlock    *block;
    char            *ptr;
    struct tm       *ltime;
    
    logMemory( module, "Allocted and not yet freed memory blocks\n" );
    for( block = memblockHead; block != NULL; block = block->next ) {
        // get pointer to memory block
        ptr = (char *)block;
        ptr += sizeof( sMemoryBlock );
        
        // get timestamp
        ltime = localtime( &(block->timestamp.tv_sec) );
        
        logMemory( module, "  0x%0*lx / %4d bytes @ %6d/%02d/%02d %02d:%02d:%02d.%03d - %s @ %s",
                   sizeof( ptr ) *2, ptr, (int)block->size,
                   ltime->tm_year + 1900, ltime->tm_mon +1, ltime->tm_mday, ltime->tm_hour, ltime->tm_min, ltime->tm_sec,
                   (int)block->timestamp.tv_usec / 1000, block->description, logGetName( block->module ));
    }
}

#define free(x) freeMemory( NULL, x )
#else
void *allocMemory( void *module, size_t size, char *description )
{
    void    *ptr;

    ptr = malloc( size );
    if( ptr == NULL ) {
        logFatal( module, msgMemory );
        Shutdown();
    }
    return( ptr );
}

void *reallocMemory( void *module, void *org, size_t size )
{
    void    *ptr;

    ptr = realloc( org, size );
    if( ptr == NULL ) {
        logFatal( module, msgMemory );
        Shutdown();
    }
    return( ptr );
}
#endif


/*
 * other functions
 */
void Shutdown( void )
{
    pth_raise( tid_main, SIGINT );
    while( true ) {
        pth_yield( NULL );
    }
}


char *hexdump( void *module, void *string, int len )
{
    int             idx = 0;
    unsigned char   *ptr;
    char            *buf;

    if( len == 0 )
        len = strlen( string );
    buf = allocMemory( module, len *3 +1, "hexdump" );
    
    ptr = string;
    while( len > 0 ) {
        sprintf( &buf[idx], "%2.2x ", *ptr );
        ptr++;
        len--;
        idx += 3;
    }

    return( buf );
}

/*
 * can't use inet_ntoa() as it is not thread-safe
 */
char *ip_addr( uint32_t ip, char *buf )
{
    static char     text[17];
    unsigned char   *ptr;
    
    buf = (buf != NULL) ? buf : text;
    ptr = (unsigned char *)&ip;
    sprintf( buf, "%d.%d.%d.%d", ptr[0], ptr[1], ptr[2], ptr[3] );
    return( buf );
}

char *knx_group( void *module, uint16_t knxaddress )
{
    char   *buf;
    
    knxaddress = ntohs( knxaddress );
    buf = allocMemory( module, 10, "knx_group" );
    sprintf( buf, "%d/%d/%d", (knxaddress >> 11) & 0x0f, (knxaddress >> 8) & 0x07, knxaddress & 0xff );
    return( buf );
}

char *knx_physical( void *module, uint16_t knxaddress )
{
    char   *buf;
    
    knxaddress = ntohs( knxaddress );
    buf = allocMemory( module, 10, "knx_physical" );
    sprintf( buf, "%d.%d.%d", (knxaddress >> 12) & 0x0f, (knxaddress >> 8) & 0x0f, knxaddress & 0xff );
    return( buf );
}

/*!
 * \brief Append 1-4 bytes to end of buffer
 * 
 * \long Be careful with conversions for low- and big-endian systems
 * If we're called with a 16-bit value, for example 1279:
 *      16-bit: 1279
 *      low-endian: ff 04
 *      big-endian: 04 ff
 *      network:    04 ff
 * 
 *      32-bit conversion (because parameter is 32-bit):
 *      low-endian: 04 ff 00 00
 *      big-endian: 00 00 04 ff
 *
 * \param       index                   start position in buffer where bytes go
 * \param       buf                     pointer to start of buffer (where index = 0)
 * \param       size                    number of bytes to append
 * \param       value                   bytes to append, numeric value
 * 
 * \return                              start position in buffer where next byte goes
 */
uint16_t AppendBytes( uint16_t index, char *buf, uint16_t size, uint32_t value )
{
#if __BYTE_ORDER == __BIG_ENDIAN
    unsigned char   *ptr;
    
    ptr = (unsigned char *)&value;
    if( size == 1 ) ptr += 3;
    if( size == 2 ) ptr += 2;
    memcpy( &buf[index], ptr, size );
#else
    memcpy( &buf[index], &value, size );
#endif
    return( index + size );
}


/*!
 * \brief Round a double to the closest full integer value
 *
 * As I could get neither calls to round, rint, nor to nearbyint to compile correctly,
 * here's a quick rounding function.
 * It works correctly for positive and negative values.
 * It (ab)uses a trick where conversion of a double to an integer just drops the decimals.
 *
 * \param       real                    real number
 *
 * \return                              number rounded to closest integer
 */
int round_double( double real )
{
    return( (real < 0) ? real -0.5 : real + 0.5 );
}


/*!
 * \brief Get minimum
 * 
 * \param       v1                      first value
 * \param       v2                      second value
 * 
 * \return                              lower value of p1 and p2
 */
uint16_t min16( uint16_t v1, uint16_t v2 )
{
    return( (v1 <= v2) ? v1 : v2 );
}


/*
void     *mempcpy( void *dest, void *source, uint16_t len )
{
        memcpy( dest, source, len );
        return( dest + len );
}
*/


/*!
 * \brief convert from hex ascii to integer
 *
 * \param       c                       hex ascii character
 * \param       r                       pointer to buffer receiving converted result
 *
 * \return                              0: ok, -1: invalid character
 */
int fromHex( unsigned char c, unsigned char *r )
{
    c = tolower( c );
    if( !isxdigit( c )) {
        return( -1 );
    }
    *r = (isalpha( c )) ? (c - 'a' + 10) : (c - '0');
    return( 0 );
}


/*!
 * \brief Sort two numbers
 * 
 * \param       p_one                   pointer to number 1
 * \param       p_two                   pointer to number 2
 * 
 * \return                              >0: 1>2, 0: 1=2, <0: 1<2
 */
static int _numsort( const void *one, const void *two )
{
    uint32_t    *p_one;
    uint32_t    *p_two;
    
    p_one = (uint32_t *)one;
    p_two = (uint32_t *)two;
    
    if( *p_one < *p_two ) {
        return( -1 );
    } else if( *p_one == *p_two ) {
        return( 0 );
    }
    return( 1 );
}


/*!
 * \brief Return next available connection id
 * 
 * Connection ids are used to identify a client connection for selected management functions
 * (such as forcibly closing the session). The ids, therefore, have no security implications
 * and are assigned consecutively.
 * If all possible ids have been used, roll-over and re-start from 1, making sure not to
 * assign the same id twice.
 * The algorithm tries to be as fast as possible and to minimize the checks for conflicts, etc.
 * 
 * Note: 0 is not used as connection id (reserved to indicate no active connection)
 * 
 * \param       module                  identifies logger for calling module
 * 
 * \return                              connection id
 */
uint32_t getConnectionId( void *module )
{
#define MAXID       0xffffffff
    static uint32_t lastconnection_id = 0;      // last assigned connection id, incremented with every new connection
    static uint32_t last_free_id = MAXID;       // all ids up to this one are available
    int             loop;
    int             entries;
    uint32_t        range;
    uint32_t        *sorted;
    
    /*
    // if next id has not been used yet, immediately return it
    if( rollover == FALSE ) {
        if( ++lastconnection_id != 0 ) {
            return( lastconnection_id );
        }
        rollover = TRUE;
        last_free_id = 0;
    }
    */
    
    // return ids up to last free one
    if( lastconnection_id < last_free_id ) {
        return( ++lastconnection_id );
    }
    
    // determine next first & last free ids
    // connection 0 is reserved for eibnetmux'c client connection to upstream server
    // first, create a sorted list of used ids greater than the last free one
    entries = 0;
    sorted = NULL;
    entries = eibGetUsedIds( module, &sorted, 0 );
    entries = eibdGetUsedIds( module, &sorted, entries );
    if( entries == 0 ) {
        if( sorted != NULL ) free( sorted );
        lastconnection_id = 1;
        last_free_id = MAXID;
        return( lastconnection_id );
    }
    qsort( sorted, entries, sizeof( uint32_t ), _numsort );
    
    // find biggest consecutive block of free ids
    lastconnection_id = 0;
    range = sorted[0] - lastconnection_id;
    for( loop = 1; loop < entries; loop++ ) {
        if( sorted[loop] - sorted[loop -1] > range ) {
            range = sorted[loop] - sorted[loop -1];
            lastconnection_id = sorted[loop -1];
        }
    }
    if( MAXID - sorted[entries -1] > range ) {
        range = MAXID - sorted[entries -1];
        lastconnection_id = sorted[entries -1];
        last_free_id = MAXID;
    } else {
        last_free_id = lastconnection_id + range -1;
    }
    
    free( sorted );
    
    return( ++lastconnection_id );
}


/*
 * readFromSocket
 * 
 * read data from socket
 * check for timeout or aborted socket connection
 */
int readFromSocket( void *module, int sock, int connid, void *ptr, uint16_t bytes, uint16_t maxbytes, unsigned int timeout )
{
    pth_event_t     ev_wakeup = NULL;
    time_t          secs;
    int             len;
    int             bytes_read;
    int             to_read;
    char            tmp;
    boolean         abort;
    unsigned char   *buf;

    logDebug( module, "Connection %d: reading %d bytes (maximum %d)", connid, bytes, maxbytes );
    
    abort = false;
    buf = ptr;
    to_read = min16( bytes, maxbytes );
    if( timeout > 0 ) {
        secs = time( NULL ) + timeout;
        ev_wakeup = pth_event( PTH_EVENT_TIME, pth_time( secs, 0 ));
    }
    for( bytes_read = 0; bytes_read < to_read; ) {
        if( ev_wakeup != NULL ) {
            len = pth_read_ev( sock, &buf[bytes_read], to_read - bytes_read, ev_wakeup );
            if( pth_event_status( ev_wakeup ) == PTH_STATUS_OCCURRED ) {
                // timeout on read
                logError( module, msgSocketNoData, connid, timeout );
                abort = true;
                break;
            }
        } else {
            len = pth_read( sock, &buf[bytes_read], to_read - bytes_read );
        }
        bytes_read += len;
        if( len == 0 ) {
            // end of file means client closed connection
            if( bytes_read == 0 ) {
                // - after the previous command - close
                logVerbose( module, msgSocketConnectionClosed, connid );
            } else {
                // - in the middle of sending something - abort
                logVerbose( module, msgSocketUnexpectedClose, connid );
            }
            abort = true;
            break;
        }
    }
    
    if( bytes_read > 0 ) {
        buf = (unsigned char *)hexdump( module, ptr, bytes_read );
        logTraceEIBD( module, msgSocketReadData, connid, bytes_read, buf );
        free( buf );
    }
    
    // skip over rest if maxbytes was exhausted
    if( abort == false ) {
        while( bytes_read < bytes ) {
            if( ev_wakeup != NULL ) {
                len = pth_read_ev( sock, &tmp, 1, ev_wakeup );
                if( pth_event_status( ev_wakeup ) == PTH_STATUS_OCCURRED ) {
                    // timeout on read
                    logError( module, msgSocketNoData, connid, timeout );
                    abort = true;
                    break;
                }
            } else {
                len = pth_read( sock, &tmp, 1 );
            }
            bytes_read += len;
            if( len == 0 ) {
                // end of file means client closed connection - abort
                logVerbose( module, msgSocketUnexpectedClose, connid );
                abort = true;
                break;
            }
        }
    }
    
    if( ev_wakeup != NULL ) {
        pth_event_free( ev_wakeup, PTH_FREE_ALL );
    }
    if( abort == true ) {
        return( -1 );
    }
    
    return( 0 );
}
