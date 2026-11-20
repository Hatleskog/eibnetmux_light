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
 * pthcompat.c - POSIX threads implementation of the GNU Pth subset used by eibnetmux
 *
 * See include/pthcompat.h for the design. In short:
 *  - one FIFO-fair run token (ticket lock); a thread runs eibnetmux code only
 *    while it holds the token, which reproduces Pth's cooperative scheduling
 *  - the token is released only where Pth would switch threads
 *  - pth_abort() does not use pthread_cancel(): it sets a flag and wakes the
 *    target (a private real-time signal interrupts ppoll(), condition waits are
 *    broadcast); the target leaves its wait, takes the token and exits with
 *    pthread_exit(), so an aborted thread never executes eibnetmux code again
 *  - mutexes held by a terminating thread are released (as Pth does)
 *
 * This program is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation; either version 3 of the License, or
 * (at your option) any later version.
 */

#ifdef HAVE_CONFIG_H
#include "config.h"
#endif

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <sched.h>
#include <stdarg.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include "include/pthcompat.h"

#define PTHC_STACKSIZE      (256 * 1024)    /* Pth used 64 KB stacks; be generous */

struct pthc_thread {
    pthread_t           tid;
    void                *(*func)( void * );
    void                *arg;
    volatile int        aborted;            /* set by pth_abort(), checked when (re)acquiring the token */
    int                 has_token;
    int                 in_list;
    pth_mutex_t         *owned;             /* pth mutexes currently held */
    pthread_cond_t      *wait_cv;           /* condition waited on without the token (gm) */
    char                name[40];
    struct pthc_thread  *next;
};

struct pthc_attr {
    char                name[40];
    int                 joinable;
    int                 prio;
};

struct pthc_event {
    struct timespec     deadline;           /* absolute, CLOCK_REALTIME */
    int                 status;
};

static pthread_mutex_t      gm = PTHREAD_MUTEX_INITIALIZER;     /* protects token & thread list, held only briefly */
static pthread_cond_t       turn_cv = PTHREAD_COND_INITIALIZER;
static unsigned long        ticket_next = 0;
static unsigned long        ticket_serving = 0;
static struct pthc_thread   *thread_list = NULL;
static long                 thread_count = 0;
static int                  initialized = 0;
static sigset_t             managed_signals;                    /* always blocked, handled by pth_sigwait() */
static int                  wake_sig;                           /* private signal used by pth_abort() to interrupt ppoll() */
static __thread struct pthc_thread *self_t = NULL;


/*
 * run token (ticket lock) - gm must be held
 */
static void turn_take_locked( void )
{
    unsigned long   my = ticket_next++;

    while( my != ticket_serving ) {
        pthread_cond_wait( &turn_cv, &gm );
    }
}

static void turn_give_locked( void )
{
    ticket_serving++;
    pthread_cond_broadcast( &turn_cv );
}


static void list_remove_locked( struct pthc_thread *t )
{
    struct pthc_thread  **pp;

    if( !t->in_list ) return;
    for( pp = &thread_list; *pp != NULL; pp = &(*pp)->next ) {
        if( *pp == t ) {
            *pp = t->next;
            break;
        }
    }
    t->in_list = 0;
    thread_count--;
}


static int list_contains( struct pthc_thread *t )
{
    struct pthc_thread  *p;

    for( p = thread_list; p != NULL; p = p->next ) {
        if( p == t ) return( 1 );
    }
    return( 0 );
}


/* release all pth mutexes held by thread (Pth does the same on thread termination) */
static void release_owned( struct pthc_thread *t )
{
    pth_mutex_t     *m;

    while( (m = t->owned) != NULL ) {
        t->owned = m->next_owned;
        m->next_owned = NULL;
        m->owner = NULL;
        m->count = 0;
        pthread_mutex_lock( &gm );
        pthread_cond_signal( &m->cv );
        pthread_mutex_unlock( &gm );
    }
}


static void owned_remove( struct pthc_thread *t, pth_mutex_t *m )
{
    pth_mutex_t     **pp;

    for( pp = &t->owned; *pp != NULL; pp = &(*pp)->next_owned ) {
        if( *pp == m ) {
            *pp = m->next_owned;
            break;
        }
    }
    m->next_owned = NULL;
}


/*
 * thread termination (normal return, pth_exit or pth_abort)
 */
static void thread_cleanup( void *arg )
{
    struct pthc_thread  *t = arg;

    pthread_setcancelstate( PTHREAD_CANCEL_DISABLE, NULL );
    pthread_mutex_lock( &gm );
    if( !t->has_token ) {
        turn_take_locked();
        t->has_token = 1;
    }
    pthread_mutex_unlock( &gm );

    release_owned( t );

    pthread_mutex_lock( &gm );
    list_remove_locked( t );
    t->has_token = 0;
    turn_give_locked();
    pthread_mutex_unlock( &gm );

    self_t = NULL;
    free( t );
}


static void check_aborted( void )
{
    if( self_t != NULL && self_t->aborted ) {
        pthread_exit( NULL );       /* runs thread_cleanup() */
    }
}


static void run_acquire( void )
{
    pthread_mutex_lock( &gm );
    turn_take_locked();
    if( self_t != NULL ) self_t->has_token = 1;
    pthread_mutex_unlock( &gm );
    check_aborted();
}


static void run_release( void )
{
    pthread_mutex_lock( &gm );
    if( self_t != NULL ) self_t->has_token = 0;
    turn_give_locked();
    pthread_mutex_unlock( &gm );
}


/* begin/end of a section in which the thread blocks without holding the run token */
static void blocking_begin( void )
{
    run_release();
}

static void blocking_end( void )
{
    int     saved_errno = errno;

    run_acquire();          /* exits here if the thread was aborted meanwhile */
    errno = saved_errno;
}


/* has pth_abort() been called for the current thread? (called without the token) */
static int abort_pending( void )
{
    int     rc;

    if( self_t == NULL ) return( 0 );
    pthread_mutex_lock( &gm );
    rc = self_t->aborted;
    pthread_mutex_unlock( &gm );
    return( rc );
}


/*
 * ppoll() that can be interrupted by pth_abort()
 * wake_sig stays blocked except inside ppoll(), so a wake-up sent after the
 * abort_pending() check is not lost: ppoll() returns EINTR immediately
 * timeout_ms < 0: no timeout; returns like poll(), -1/EINTR on abort
 */
static int ppoll_abortable( struct pollfd *fds, nfds_t nfds, int timeout_ms )
{
    sigset_t        mask;
    struct timespec ts;

    if( abort_pending()) {
        errno = EINTR;
        return( -1 );
    }
    pthread_sigmask( SIG_SETMASK, NULL, &mask );
    sigdelset( &mask, wake_sig );
    if( timeout_ms >= 0 ) {
        ts.tv_sec = timeout_ms / 1000;
        ts.tv_nsec = (long)(timeout_ms % 1000) * 1000000L;
    }
    return( ppoll( fds, nfds, (timeout_ms >= 0) ? &ts : NULL, &mask ));
}


/*
 * wait on a condition variable without the run token
 * must be called while holding the token, returns holding the token
 */
static int wait_cond( pthread_cond_t *cv, const struct timespec *deadline )
{
    int     rc = 0;

    pthread_mutex_lock( &gm );
    if( self_t != NULL ) {
        self_t->has_token = 0;
        self_t->wait_cv = cv;           /* pth_abort() broadcasts it */
    }
    turn_give_locked();
    if( self_t == NULL || !self_t->aborted ) {
        if( deadline != NULL ) {
            rc = pthread_cond_timedwait( cv, &gm, deadline );
        } else {
            rc = pthread_cond_wait( cv, &gm );
        }
    }
    turn_take_locked();
    if( self_t != NULL ) {
        self_t->wait_cv = NULL;
        self_t->has_token = 1;
    }
    pthread_mutex_unlock( &gm );
    check_aborted();
    return( rc );
}


/*
 * library control
 */
static void wake_handler( int sig )
{
    (void)sig;          /* only interrupts ppoll() of an aborted thread */
}


int pth_init( void )
{
    struct pthc_thread  *t;
    struct sigaction    sa;

    if( initialized ) return( TRUE );
    initialized = 1;

    sigemptyset( &managed_signals );
    sigaddset( &managed_signals, SIGINT );
    sigaddset( &managed_signals, SIGTERM );
    sigaddset( &managed_signals, SIGUSR2 );
    wake_sig = SIGRTMIN;
    memset( &sa, 0, sizeof( sa ));
    sa.sa_handler = wake_handler;       /* no SA_RESTART: interrupts ppoll() */
    sigemptyset( &sa.sa_mask );
    sigaction( wake_sig, &sa, NULL );
    sigaddset( &managed_signals, wake_sig );
    pthread_sigmask( SIG_BLOCK, &managed_signals, NULL );       /* inherited by all threads */

    t = calloc( 1, sizeof( struct pthc_thread ));
    if( t == NULL ) return( FALSE );
    t->tid = pthread_self();
    strcpy( t->name, "main" );
    pthread_setcancelstate( PTHREAD_CANCEL_DISABLE, NULL );

    self_t = t;
    pthread_mutex_lock( &gm );
    t->in_list = 1;
    t->next = thread_list;
    thread_list = t;
    thread_count++;
    turn_take_locked();
    t->has_token = 1;
    pthread_mutex_unlock( &gm );
    return( TRUE );
}

/* Pth initialises itself implicitly on first use - do the same */
static inline void ensure_init( void )
{
    if( !initialized ) pth_init();
}


int pth_kill( void )
{
    /* the process terminates right after this call; remaining threads end with it */
    return( TRUE );
}


long pth_ctrl( unsigned long query, ... )
{
    va_list             ap;
    FILE                *fp;
    struct pthc_thread  *t;
    long                rc = 0;

    ensure_init();
    va_start( ap, query );
    if( query & PTH_CTRL_GETTHREADS ) {
        rc = thread_count;
    } else if( query & PTH_CTRL_DUMPSTATE ) {
        fp = va_arg( ap, FILE * );
        fprintf( fp, "eibnetmux thread state (POSIX threads, %ld threads)\n", thread_count );
        for( t = thread_list; t != NULL; t = t->next ) {
            fprintf( fp, "  thread %p '%s'%s\n", (void *)t, t->name, (t == self_t) ? " (current)" : "" );
        }
    }
    va_end( ap );
    return( rc );
}


/*
 * threads
 */
pth_attr_t pth_attr_new( void )
{
    pth_attr_t  a = calloc( 1, sizeof( struct pthc_attr ));

    if( a != NULL ) {
        strcpy( a->name, "unknown" );
        a->joinable = TRUE;
    }
    return( a );
}


pth_attr_t pth_attr_of( pth_t t )
{
    pth_attr_t  a = pth_attr_new();

    if( a != NULL && t != NULL ) {
        snprintf( a->name, sizeof( a->name ), "%s", t->name );
    }
    return( a );
}


int pth_attr_set( pth_attr_t a, int field, ... )
{
    va_list     ap;

    if( a == NULL ) return( FALSE );
    va_start( ap, field );
    switch( field ) {
        case PTH_ATTR_NAME:
            snprintf( a->name, sizeof( a->name ), "%s", va_arg( ap, char * ));
            break;
        case PTH_ATTR_JOINABLE:
            a->joinable = va_arg( ap, int );
            break;
        case PTH_ATTR_PRIO:
            a->prio = va_arg( ap, int );     /* priorities are not used with POSIX threads */
            break;
    }
    va_end( ap );
    return( TRUE );
}


int pth_attr_destroy( pth_attr_t a )
{
    free( a );
    return( TRUE );
}


static void *trampoline( void *arg )
{
    struct pthc_thread  *t = arg;
    void                *rc;
    char                name[16];
    size_t              len;

    self_t = t;
    pthread_setcancelstate( PTHREAD_CANCEL_DISABLE, NULL );
    pthread_setcanceltype( PTHREAD_CANCEL_DEFERRED, NULL );
    len = strlen( t->name );
    if( len > sizeof( name ) - 1 ) len = sizeof( name ) - 1;     // kernel limit: 15 characters
    memcpy( name, t->name, len );
    name[len] = '\0';
    pthread_setname_np( pthread_self(), name );

    pthread_cleanup_push( thread_cleanup, t );
    run_acquire();
    rc = t->func( t->arg );
    pthread_cleanup_pop( 1 );
    return( rc );
}


pth_t pth_spawn( pth_attr_t a, void *(*func)( void * ), void *arg )
{
    struct pthc_thread  *t;
    pthread_attr_t      pa;
    int                 rc;

    ensure_init();
    if( (t = calloc( 1, sizeof( struct pthc_thread ))) == NULL ) return( NULL );
    t->func = func;
    t->arg = arg;
    snprintf( t->name, sizeof( t->name ), "%s", (a != NULL) ? a->name : "unknown" );

    /*
     * eibnetmux never joins threads - always create them detached
     * (a joinable but never joined POSIX thread would leak its stack)
     */
    pthread_attr_init( &pa );
    pthread_attr_setdetachstate( &pa, PTHREAD_CREATE_DETACHED );
    pthread_attr_setstacksize( &pa, (PTHC_STACKSIZE < PTHREAD_STACK_MIN) ? PTHREAD_STACK_MIN : PTHC_STACKSIZE );

    pthread_mutex_lock( &gm );
    t->in_list = 1;
    t->next = thread_list;
    thread_list = t;
    thread_count++;
    pthread_mutex_unlock( &gm );

    /* the new thread waits for the run token, i.e. it starts running when we yield - like Pth */
    rc = pthread_create( &t->tid, &pa, trampoline, t );
    pthread_attr_destroy( &pa );
    if( rc != 0 ) {
        pthread_mutex_lock( &gm );
        list_remove_locked( t );
        pthread_mutex_unlock( &gm );
        free( t );
        errno = rc;
        return( NULL );
    }
    return( t );
}


pth_t pth_self( void )
{
    ensure_init();
    return( self_t );
}


int pth_yield( pth_t t )
{
    (void)t;
    ensure_init();
    run_release();
    sched_yield();
    run_acquire();
    return( TRUE );
}


void pth_exit( void *value )
{
    ensure_init();
    pthread_exit( value );      /* thread_cleanup() releases token and mutexes */
}


int pth_abort( pth_t t )
{
    ensure_init();
    if( t == NULL ) {
        errno = EINVAL;
        return( FALSE );
    }
    if( t == self_t ) {
        pth_exit( NULL );
    }
    /* caller holds the run token, so t is not running eibnetmux code right now */
    pthread_mutex_lock( &gm );
    if( !list_contains( t )) {
        pthread_mutex_unlock( &gm );
        errno = ESRCH;
        return( FALSE );
    }
    t->aborted = 1;
    if( t->wait_cv != NULL ) pthread_cond_broadcast( t->wait_cv );
    pthread_kill( t->tid, wake_sig );   /* t is still in the list, so it has not exited */
    pthread_mutex_unlock( &gm );
    return( TRUE );
}


int pth_raise( pth_t t, int sig )
{
    int     rc = FALSE;

    ensure_init();
    pthread_mutex_lock( &gm );
    if( t != NULL && list_contains( t ) && !t->aborted ) {
        rc = (pthread_kill( t->tid, sig ) == 0) ? TRUE : FALSE;
    }
    pthread_mutex_unlock( &gm );
    return( rc );
}


/*
 * time & events
 */
pth_time_t pth_time( long sec, long usec )
{
    pth_time_t  t;

    t.tv_sec = sec + usec / 1000000;
    t.tv_usec = usec % 1000000;
    return( t );
}


pth_time_t pth_timeout( long sec, long usec )
{
    pth_time_t  t;

    gettimeofday( &t, NULL );
    t.tv_sec += sec;
    t.tv_usec += usec;
    t.tv_sec += t.tv_usec / 1000000;
    t.tv_usec %= 1000000;
    return( t );
}


pth_event_t pth_event( unsigned long spec, ... )
{
    va_list         ap;
    pth_event_t     ev;
    pth_time_t      t;

    if( (spec & PTH_EVENT_TIME) == 0 ) {
        errno = EINVAL;
        return( NULL );
    }
    if( (ev = calloc( 1, sizeof( struct pthc_event ))) == NULL ) return( NULL );
    va_start( ap, spec );
    t = va_arg( ap, pth_time_t );
    va_end( ap );
    ev->deadline.tv_sec = t.tv_sec;
    ev->deadline.tv_nsec = t.tv_usec * 1000;
    ev->status = PTH_STATUS_PENDING;
    return( ev );
}


int pth_event_status( pth_event_t ev )
{
    return( (ev != NULL) ? ev->status : PTH_STATUS_PENDING );
}


int pth_event_free( pth_event_t ev, int mode )
{
    (void)mode;
    free( ev );
    return( TRUE );
}


/* milliseconds until deadline (>= 0), -1 for no deadline */
static int ms_until( pth_event_t ev )
{
    struct timespec now;
    long long       ms;

    if( ev == NULL ) return( -1 );
    clock_gettime( CLOCK_REALTIME, &now );
    ms = (long long)(ev->deadline.tv_sec - now.tv_sec) * 1000 + (ev->deadline.tv_nsec - now.tv_nsec) / 1000000;
    if( ms < 0 ) ms = 0;
    if( ms > INT_MAX ) ms = INT_MAX;
    return( (int)ms );
}


static int sleep_released( struct timespec *req )
{
    struct timespec end, now;
    long long       ms;

    clock_gettime( CLOCK_MONOTONIC, &end );
    end.tv_sec += req->tv_sec;
    end.tv_nsec += req->tv_nsec;
    while( end.tv_nsec >= 1000000000L ) {
        end.tv_sec++;
        end.tv_nsec -= 1000000000L;
    }
    blocking_begin();
    for( ;; ) {
        clock_gettime( CLOCK_MONOTONIC, &now );
        ms = (long long)(end.tv_sec - now.tv_sec) * 1000 + (end.tv_nsec - now.tv_nsec + 999999) / 1000000;
        if( ms <= 0 ) break;
        if( ms > INT_MAX ) ms = INT_MAX;
        if( ppoll_abortable( NULL, 0, (int)ms ) == -1 && errno == EINTR && abort_pending()) break;
    }
    blocking_end();
    return( 0 );
}


int pth_nap( pth_time_t naptime )
{
    struct timespec req;

    ensure_init();
    req.tv_sec = naptime.tv_sec;
    req.tv_nsec = naptime.tv_usec * 1000;
    return( sleep_released( &req ) == 0 ? TRUE : FALSE );
}


int pth_usleep( unsigned int usec )
{
    struct timespec req;

    ensure_init();
    req.tv_sec = usec / 1000000;
    req.tv_nsec = (usec % 1000000) * 1000;
    return( sleep_released( &req ));
}


/*
 * synchronisation
 * pth mutexes are recursive and owned by a thread; all state is protected by the run token
 */
int pth_mutex_init( pth_mutex_t *m )
{
    m->owner = NULL;
    m->count = 0;
    m->next_owned = NULL;
    pthread_cond_init( &m->cv, NULL );
    return( TRUE );
}


static void mutex_take( pth_mutex_t *m, unsigned int count )
{
    while( m->owner != NULL ) {
        wait_cond( &m->cv, NULL );
    }
    m->owner = self_t;
    m->count = count;
    m->next_owned = self_t->owned;
    self_t->owned = m;
}


static void mutex_drop( pth_mutex_t *m )
{
    owned_remove( self_t, m );
    m->owner = NULL;
    m->count = 0;
    pthread_mutex_lock( &gm );
    pthread_cond_signal( &m->cv );
    pthread_mutex_unlock( &gm );
}


int pth_mutex_acquire( pth_mutex_t *m, int tryonly, pth_event_t ev )
{
    (void)ev;       /* eibnetmux never uses an event here */
    ensure_init();
    if( m->owner == self_t ) {
        m->count++;
        return( TRUE );
    }
    if( tryonly && m->owner != NULL ) {
        errno = EBUSY;
        return( FALSE );
    }
    mutex_take( m, 1 );
    return( TRUE );
}


int pth_mutex_release( pth_mutex_t *m )
{
    ensure_init();
    if( m->owner != self_t || m->count == 0 ) {
        errno = EPERM;
        return( FALSE );
    }
    if( --m->count == 0 ) {
        mutex_drop( m );
    }
    return( TRUE );
}


int pth_cond_init( pth_cond_t *c )
{
    pthread_cond_init( &c->cv, NULL );
    c->waiters = 0;
    c->wakeups = 0;
    return( TRUE );
}


/*
 * wait for pth_cond_notify() without the run token (Pth has no spurious wake-ups:
 * only a notification, the timeout or pth_abort() end the wait)
 */
static int cond_wait_notified( pth_cond_t *c, const struct timespec *deadline )
{
    int     rc = 0;

    pthread_mutex_lock( &gm );
    c->waiters++;
    if( self_t != NULL ) {
        self_t->has_token = 0;
        self_t->wait_cv = &c->cv;
    }
    turn_give_locked();
    while( c->wakeups == 0 && rc != ETIMEDOUT && (self_t == NULL || !self_t->aborted )) {
        if( deadline != NULL ) {
            rc = pthread_cond_timedwait( &c->cv, &gm, deadline );
        } else {
            pthread_cond_wait( &c->cv, &gm );
        }
    }
    if( c->wakeups > 0 ) {
        c->wakeups--;
        rc = 0;
    }
    c->waiters--;
    if( c->wakeups > c->waiters ) c->wakeups = c->waiters;
    turn_take_locked();
    if( self_t != NULL ) {
        self_t->wait_cv = NULL;
        self_t->has_token = 1;
    }
    pthread_mutex_unlock( &gm );
    check_aborted();
    return( rc );
}


int pth_cond_await( pth_cond_t *c, pth_mutex_t *m, pth_event_t ev )
{
    unsigned int    count;
    int             rc;

    ensure_init();
    if( m->owner != self_t ) {
        errno = EDEADLK;
        return( FALSE );
    }
    count = m->count;
    mutex_drop( m );
    if( ev != NULL && ev->status == PTH_STATUS_OCCURRED ) {
        rc = ETIMEDOUT;
    } else {
        rc = cond_wait_notified( c, (ev != NULL) ? &ev->deadline : NULL );
    }
    if( rc == ETIMEDOUT && ev != NULL ) {
        ev->status = PTH_STATUS_OCCURRED;
    }
    mutex_take( m, count );
    return( TRUE );
}


int pth_cond_notify( pth_cond_t *c, int broadcast )
{
    pthread_mutex_lock( &gm );
    if( c->wakeups < c->waiters ) {
        c->wakeups = broadcast ? c->waiters : c->wakeups + 1;
        pthread_cond_broadcast( &c->cv );       /* waiters re-check the wake-up count */
    }
    pthread_mutex_unlock( &gm );
    return( TRUE );
}


/*
 * signals
 * SIGINT, SIGTERM, SIGUSR2 stay blocked in every thread and are
 * received synchronously by the main thread in pth_sigwait()
 */
int pth_sigmask( int how, const sigset_t *set, sigset_t *oset )
{
    int     rc;

    ensure_init();
    rc = pthread_sigmask( how, set, oset );
    pthread_sigmask( SIG_BLOCK, &managed_signals, NULL );
    return( rc == 0 ? TRUE : FALSE );
}


int pth_sigwait( const sigset_t *set, int *sig )
{
    int     rc;

    ensure_init();
    blocking_begin();
    rc = sigwait( set, sig );
    blocking_end();
    return( rc );
}


/*
 * I/O
 * like Pth: try first without blocking while holding the run token,
 * only if the operation would block, wait for the descriptor without the token
 */

/* returns 1 = ready, 0 = event occurred (timeout), -1 = error */
static int wait_fd( int fd, short events, pth_event_t ev )
{
    struct pollfd   p;
    int             rc;

    p.fd = fd;
    p.events = events;
    p.revents = 0;
    if( ev != NULL && ev->status == PTH_STATUS_OCCURRED ) return( 0 );
    blocking_begin();
    do {
        rc = ppoll_abortable( &p, 1, ms_until( ev ));
    } while( rc == -1 && errno == EINTR && !abort_pending());
    blocking_end();         /* an aborted thread exits here */
    if( rc == 0 ) {
        if( ev != NULL ) ev->status = PTH_STATUS_OCCURRED;
        return( 0 );
    }
    return( (rc < 0) ? -1 : 1 );
}


static int would_block( int err )
{
    return( err == EAGAIN || err == EWOULDBLOCK );
}


/* temporarily switch descriptor to non-blocking mode (only while holding the run token) */
static int nb_on( int fd )
{
    int     flags = fcntl( fd, F_GETFL );

    if( flags != -1 && !(flags & O_NONBLOCK) ) {
        fcntl( fd, F_SETFL, flags | O_NONBLOCK );
    }
    return( flags );
}

static void nb_off( int fd, int flags )
{
    int     saved_errno = errno;

    if( flags != -1 && !(flags & O_NONBLOCK) ) {
        fcntl( fd, F_SETFL, flags );
    }
    errno = saved_errno;
}


ssize_t pth_read_ev( int fd, void *buf, size_t nbytes, pth_event_t ev )
{
    ssize_t rc;
    int     flags, w;

    ensure_init();
    for( ;; ) {
        flags = nb_on( fd );
        rc = read( fd, buf, nbytes );
        nb_off( fd, flags );
        if( rc >= 0 || (!would_block( errno ) && errno != EINTR) ) return( rc );
        if( (w = wait_fd( fd, POLLIN, ev )) <= 0 ) {
            if( w == 0 ) errno = EINTR;
            return( -1 );
        }
    }
}


ssize_t pth_read( int fd, void *buf, size_t nbytes )
{
    return( pth_read_ev( fd, buf, nbytes, NULL ));
}


/* like Pth: write all bytes (unless an error or the event occurs) */
ssize_t pth_write_ev( int fd, const void *buf, size_t nbytes, pth_event_t ev )
{
    const char  *p = buf;
    size_t      done = 0;
    ssize_t     rc;
    int         flags, w;

    ensure_init();
    while( done < nbytes ) {
        flags = nb_on( fd );
        rc = write( fd, p + done, nbytes - done );
        nb_off( fd, flags );
        if( rc > 0 ) {
            done += rc;
            continue;
        }
        if( rc == -1 && errno == EINTR ) continue;
        if( rc == -1 && would_block( errno )) {
            if( (w = wait_fd( fd, POLLOUT, ev )) <= 0 ) {
                if( w == 0 ) errno = EINTR;
                return( (done > 0) ? (ssize_t)done : -1 );
            }
            continue;
        }
        return( (done > 0) ? (ssize_t)done : -1 );
    }
    return( (ssize_t)done );
}


ssize_t pth_write( int fd, const void *buf, size_t nbytes )
{
    return( pth_write_ev( fd, buf, nbytes, NULL ));
}


/*
 * note: like Pth, a blocking descriptor makes this call wait for data
 * even if MSG_DONTWAIT is passed in flags
 */
ssize_t pth_recvfrom_ev( int fd, void *buf, size_t nbytes, int flags, struct sockaddr *from, socklen_t *fromlen, pth_event_t ev )
{
    ssize_t rc;
    int     w;

    ensure_init();
    for( ;; ) {
        rc = recvfrom( fd, buf, nbytes, flags | MSG_DONTWAIT, from, fromlen );
        if( rc >= 0 || (!would_block( errno ) && errno != EINTR) ) return( rc );
        if( (w = wait_fd( fd, POLLIN, ev )) <= 0 ) {
            if( w == 0 ) errno = EINTR;
            return( -1 );
        }
    }
}


ssize_t pth_recvfrom( int fd, void *buf, size_t nbytes, int flags, struct sockaddr *from, socklen_t *fromlen )
{
    return( pth_recvfrom_ev( fd, buf, nbytes, flags, from, fromlen, NULL ));
}


ssize_t pth_sendto( int fd, const void *buf, size_t nbytes, int flags, const struct sockaddr *to, socklen_t tolen )
{
    ssize_t rc;

    ensure_init();
    for( ;; ) {
        rc = sendto( fd, buf, nbytes, flags | MSG_DONTWAIT, to, tolen );
        if( rc >= 0 || (!would_block( errno ) && errno != EINTR) ) return( rc );
        if( wait_fd( fd, POLLOUT, NULL ) < 0 ) return( -1 );
    }
}


int pth_accept( int fd, struct sockaddr *addr, socklen_t *addrlen )
{
    int     rc, flags;

    ensure_init();
    for( ;; ) {
        flags = nb_on( fd );
        rc = accept( fd, addr, addrlen );
        nb_off( fd, flags );
        if( rc >= 0 ) return( rc );
        if( !would_block( errno ) && errno != EINTR && errno != ECONNABORTED ) return( -1 );
        if( wait_fd( fd, POLLIN, NULL ) < 0 ) return( -1 );
    }
}
