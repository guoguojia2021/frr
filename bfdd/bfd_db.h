/**
 * zebra_db.h: for db
 */
#include "bfd.h"

#ifndef _Z_DB_H
#define _Z_DB_H

#ifdef HAVE_REDIS

#include "/usr/local/include/sw/redis++/redis_db.h"

#define BFD_DB_MAX_KEY_LEN      128
#define BFD_DB_MAX_VALUE_LEN    50

extern void bfd_db_init(void);
extern void bfd_Db_GetSessStatus(struct bfd_session *bs);

#else /* !HAVE_REDIS */

static inline void bfd_db_init(void) {}
static inline void bfd_Db_GetSessStatus(struct bfd_session *bs) {}

#endif /* HAVE_REDIS */

#endif /* _ZEBRA_BFD_H */


