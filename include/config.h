/***************************************************************************
 *                                                                         *
 *   ____ ___  _ ____ ___  _ ________  _                                   *
 *  / ___\\  \///_   \\  \///  __/\  \//                                   *
 *  |    \ \  /  /   / \  / | |  _ \  /                                    *
 *  \___ | / /  /   /_ / /  | |_// / /                                     *
 *  \____//_/   \____//_/   \____\/_/                                      *
 *                                                                         *
 *  Syzygy                                                                 *
 *                                                                         *
 *  Created by Hamza Bensliman <benslimanh> for 2026                       *
 *                                                                         *
 *  This software is licensed under the terms of the MIT license.          *
 *  You may use, copy, modify, merge, publish, distribute and/or sell      *
 *  copies of the Software, and permit persons to whom the Software is     *
 *  furnished to do so, under the terms of the MIT license.                *
 *                                                                         *
 *  This software is distributed on an "AS IS" basis, WITHOUT WARRANTY OF  *
 *  ANY KIND, either express or implied.                                   *
 *                                                                         *
 ***************************************************************************/

/*
 * config.h - Declarative configuration file parser (syzygy.conf).
 *
 * Precedence: built-in defaults -> syzygy.conf (or -f <path>) -> CLI flags.
 */
#ifndef SYZYGY_CONFIG_H
#define SYZYGY_CONFIG_H

#include "common.h"

void        config_defaults(syzygy_config_t *cfg);
int         config_parse_string(syzygy_config_t *cfg, const char *text,
                                char *errbuf, size_t errcap);
int         config_load_file(syzygy_config_t *cfg, const char *path,
                             char *errbuf, size_t errcap);
int         config_parse_lb_policy(const char *spec, int *algo_out,
                                   char *cookie_out, size_t cookie_cap);
const char *config_lb_policy_name(int algo);
bool        config_valid_cookie_name(const char *name);
int         config_add_v1module(syzygy_config_t *cfg, const char *spec);

#endif /* SYZYGY_CONFIG_H */
