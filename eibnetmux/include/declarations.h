/*
 * eibnetmux - eibnet/ip multiplexer
 * Copyright (C) 2006-2008 Urs Zurbuchen <going_nuts@users.sourceforge.net>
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
 * Function and variable declarations
 */
 
#ifndef DECLARATIONS_H_
#define DECLARATIONS_H_

#ifdef HAVE_CONFIG_H
#include "config.h"
#endif

#include <stdio.h>

/*
 * function declarations
 */
// config.c
extern int      ConfigLoad( int argc, char **argv );
extern void     configRelease( void );
extern sSecurityConfig *configReadSecurity( void );
extern void     configSecurityReleaseMemory( sSecurityConfig *secConf );
extern eSecAddrType securityCheck( sSecurityAddr *rules, uint32_t ip, int *rule );
extern const char *securityTypeName( eSecAddrType type );
extern void     Usage( FILE *fp, char *progname );

// network.c
extern int      init_network( void );
extern int      network_getsourceaddress( uint32_t dest, uint32_t *src );

// util.c
extern void     Shutdown( void );
extern char     *hexdump( void *logger, void *string, int len );
extern char     *ip_addr( uint32_t ip, char *buf );
extern char     *knx_group( void *logger, uint16_t knxaddress );
extern char     *knx_physical( void *logger, uint16_t knxaddress );
extern void     *allocMemory( void *logger, size_t size, char *description );
#ifdef WITH_MEMORY
extern void     freeMemory( void *module, void *mem );
extern void     dumpMemory( void *module );
#endif
extern void     *reallocMemory( void *logger, void *org, size_t size );
// extern void     *mempcpy( void *dest, void *source, uint16_t len );
extern void     AbortSignalHandler( int signal );
extern uint16_t AppendBytes( uint16_t index, char *buf, uint16_t size, uint32_t value );
extern int      round_double( double real );
extern uint16_t min16( uint16_t v1, uint16_t v2 );
extern int      fromHex( unsigned char c, unsigned char *r );
extern uint32_t getConnectionId( void *logger );
extern int      readFromSocket( void *logger, int sock, int clientid, void *ptr, uint16_t bytes, uint16_t maxbytes, unsigned int timeout );

// server.c
extern void     *EIBnetServer( void *arg );
extern void     EIBnetServerSecurityReload( void );

// client.c
extern void     EIBnetClientSwitchConnectionType( uint8_t type );
extern void     *EIBnetClient( void *arg );
extern int      EIBnetClientGetConnectionById( uint8_t channelid );

// eibnetip.c
extern int      eibGetUsedIds( void *system, uint32_t **array, int entries );
extern unsigned char *eibNetModifyRequest( void *, unsigned char *buf, uint16_t len, uint8_t type );

// eibdserver.c
extern int      eibdGetUsedIds( void *system, uint32_t **array, int entries );
extern char     *eibdServerStatus( void );
extern void     *EIBDListener( void *arg );
extern void     EIBDSecurityReload( void );

/*
 * global variables declarations
 */
extern boolean                  exitSelected;
extern uint8_t                  runMode;
extern sConfig                  config;
extern uint32_t                 MyIpAddress;
extern sShutdownHandlers        callbacks[shutdownEntries];
extern pth_t                    tid_main;
extern time_t                   startupTime;


#endif /*DECLARATIONS_H_*/
