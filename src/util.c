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
        logFatal( module, msgMemory, description );
        Shutdown();
    }
    return( ptr );
}

void *reallocMemory( void *module, void *org, size_t size )
{
    void    *ptr;

    ptr = realloc( org, size );
    if( ptr == NULL ) {
        logFatal( module, msgMemory, "realloc" );
        Shutdown();
    }
    return( ptr );
}


/*
 * other functions
 */
void Shutdown( void )
{
    exitStatus = 1;     // only called after a fatal error: exit status 1, so systemd (Restart=on-failure) restarts us (1.0.1)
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


