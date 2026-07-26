/**
 * zebra_db.h: for db
 */

#ifndef _Z_DB_H
#define _Z_DB_H

#ifdef HAVE_REDIS

#include "/usr/local/include/sw/redis++/redis_db.h"

#define ZEBRA_DB_MAX_KEY_LEN      256
#define ZEBRA_DB_MAX_VALUE_LEN    50

extern void zebra_db_init(void);
extern int zebra_Db_GetVrfAlias(const char *vrfname, char *aliasName, int aliasNameLen);

#else /* !HAVE_REDIS */

static inline void zebra_db_init(void) {}
static inline int zebra_Db_GetVrfAlias(const char *vrfname, char *aliasName,
				       int aliasNameLen)
{
	return 1;
}

#endif /* HAVE_REDIS */

#endif /* _ZEBRA_BFD_H */


