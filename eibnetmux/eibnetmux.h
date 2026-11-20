/*
 * eibnetmux - eibnet/ip multiplexer
 * Copyright (C) 2006-2009 Urs Zurbuchen <going_nuts@users.sourceforge.net>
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
 */
 
#ifndef EIBNETMUX_H_
#define EIBNETMUX_H_


/*
 * configuration
 */

/*********************************************
 *                                           *
 * no configurable settings below this point *
 *                                           *
 *********************************************/

#ifdef HAVE_CONFIG_H
#include "config.h"
#endif

#include <sys/types.h>

#include "include/types.h"
#include "include/util.h"

#include "include/eibnetip.h"

/*
 * constants
 */
#define false                   0
#define true                    1
#define MP_SHUTDOWN             "shutdown"

#ifndef PROGRAM_NAME
#define PROGRAM_NAME            "eibnetmux"
#endif

#define SERVER_EIBNET           1

#define BUFSIZE_IPADDR          17


/*
 * enum constants
 */
typedef enum _eRunMode {
    runStartup,
    runNormal,
    runShutdown,
} eRunMode;

typedef enum _eEIBConnection {
    eibConEIBNetIPTunnel = 1,                   // the only upstream connection type
} eEIBConnection;

typedef struct {
    char            *system_name;
    char            *hostname;
    uint32_t        ip;
    uint8_t         eibConnectionType:4;
    uint8_t         tunnelmode;                 // monitor or not
    char            *eibConnectionParam;
    uint32_t        eibServerIP;
    uint16_t        eibServerPort;
    unsigned int    log_level;
    char            *log_dest;
    uint8_t         servers;
    uint32_t        eib_ip;
    uint16_t        eib_port;
    int             dump;
} sConfig;

#include "include/declarations.h"

#endif /* EIBNETMUX_H_ */
