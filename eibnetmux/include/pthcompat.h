/*
 * eibnetmux - eibnet/ip multiplexer
 * Copyright (C) 2026 Espen Hatleskog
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
 * along with this program.  If not, see <https://www.gnu.org/licenses/>.
 *
 * pthcompat.h - POSIX threads implementation of the subset of the GNU Pth API
 *               used by eibnetmux
 *
 * eibnetmux was written for GNU Pth, a non-preemptive (cooperative) threading
 * library which is no longer maintained or packaged by current distributions.
 * Large parts of the code rely on Pth's cooperative semantics: shared data
 * structures (queues, connection tables, statistics, memory lists, the logger)
 * are only switched away from at well-defined points (I/O that would block,
 * pth_yield, pth_nap, pth_cond_await, contended pth_mutex_acquire, pth_sigwait).
 *
 * To keep exactly these semantics on top of POSIX threads, every eibnetmux
 * thread must hold a single global, FIFO-fair "run token" while it executes
 * eibnetmux code. The token is only given up at the same points where Pth would
 * have switched threads. I/O wrappers first try the operation without blocking
 * (like Pth does) and only release the token if the call would block.
 * Hence no additional locking is required in the rest of the code.
 *
 * This program is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation; either version 3 of the License, or
 * (at your option) any later version.
 */

#ifndef PTHCOMPAT_H_
#define PTHCOMPAT_H_

#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <sys/types.h>
#include <sys/time.h>
#include <sys/socket.h>

#ifndef FALSE
#define FALSE   (0)
#endif
#ifndef TRUE
#define TRUE    (!FALSE)
#endif

typedef struct pthc_thread  *pth_t;
typedef struct pthc_attr    *pth_attr_t;
typedef struct pthc_event   *pth_event_t;
typedef struct timeval      pth_time_t;

typedef struct pthc_mutex {
    struct pthc_thread  *owner;         /* thread holding the mutex (recursive) */
    unsigned int        count;
    struct pthc_mutex   *next_owned;    /* list of mutexes held by owner */
    pthread_cond_t      cv;             /* waiters for this mutex */
} pth_mutex_t;

typedef struct pthc_cond {
    pthread_cond_t      cv;
    unsigned int        waiters;        /* threads in pth_cond_await() */
    unsigned int        wakeups;        /* pending notifications (<= waiters) */
} pth_cond_t;

typedef struct pthc_message {           /* Pth message ports are not used - placeholder */
    void                *m_next;
} pth_message_t;

#define PTH_ATTR_NAME           1
#define PTH_ATTR_JOINABLE       2
#define PTH_ATTR_PRIO           3
#define PTH_PRIO_MAX            5
#define PTH_PRIO_STD            0
#define PTH_EVENT_TIME          1
#define PTH_STATUS_PENDING      0
#define PTH_STATUS_OCCURRED     1
#define PTH_FREE_THIS           0
#define PTH_FREE_ALL            1

/* library control */
extern int          pth_init( void );
extern int          pth_kill( void );

/* threads */
extern pth_attr_t   pth_attr_new( void );
extern pth_attr_t   pth_attr_of( pth_t t );
extern int          pth_attr_set( pth_attr_t a, int field, ... );
extern int          pth_attr_destroy( pth_attr_t a );
extern pth_t        pth_spawn( pth_attr_t a, void *(*func)( void * ), void *arg );
extern pth_t        pth_self( void );
extern int          pth_yield( pth_t t );
extern int          pth_abort( pth_t t );
extern int          pth_raise( pth_t t, int sig );

/* time & events */
extern pth_time_t   pth_time( long sec, long usec );
extern pth_time_t   pth_timeout( long sec, long usec );
extern pth_event_t  pth_event( unsigned long spec, ... );
extern int          pth_event_status( pth_event_t ev );
extern int          pth_event_free( pth_event_t ev, int mode );
extern int          pth_nap( pth_time_t naptime );

/* synchronisation */
extern int          pth_mutex_init( pth_mutex_t *m );
extern int          pth_mutex_acquire( pth_mutex_t *m, int tryonly, pth_event_t ev );
extern int          pth_mutex_release( pth_mutex_t *m );
extern int          pth_cond_init( pth_cond_t *c );
extern int          pth_cond_await( pth_cond_t *c, pth_mutex_t *m, pth_event_t ev );
extern int          pth_cond_notify( pth_cond_t *c, int broadcast );

/* signals */
extern int          pth_sigmask( int how, const sigset_t *set, sigset_t *oset );
extern int          pth_sigwait( const sigset_t *set, int *sig );

/* I/O */
extern ssize_t      pth_recvfrom( int fd, void *buf, size_t nbytes, int flags, struct sockaddr *from, socklen_t *fromlen );
extern ssize_t      pth_recvfrom_ev( int fd, void *buf, size_t nbytes, int flags, struct sockaddr *from, socklen_t *fromlen, pth_event_t ev );
extern ssize_t      pth_sendto( int fd, const void *buf, size_t nbytes, int flags, const struct sockaddr *to, socklen_t tolen );

#endif /*PTHCOMPAT_H_*/
