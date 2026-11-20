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
#include <arpa/inet.h>

#include "include/pthcompat.h"

#include "eibnetmux.h"
#include "include/log.h"


/*
 * memory management
 */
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

