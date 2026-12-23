/*
 * Veil-Xfer — Encrypted File Sharing over Tor
 * Copyright (C) 2026  Abinav
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program.  If not, see <https://www.gnu.org/licenses/>.
 */

#ifndef GUI_DRAWER_H
#define GUI_DRAWER_H

#include "app.h"

/* Zone 3: Collapsible Telemetry Drawer (Active Transfer | Share Link & QR | Crypto Logs) */
GtkWidget *gui_drawer_build(void);
void       gui_drawer_set_expanded(gboolean expanded);
void       gui_drawer_select_tab(int tab_index);
void       gui_drawer_sync_mode(int mode);
void       gui_drawer_update_address(const char *addr);
void       gui_drawer_update_fileid(const char *file_id);
void       gui_drawer_update_transfer(int target, double fraction,
                                      const char *phase_text,
                                      const char *speed_text);
void       gui_drawer_update_counts(int downloads, int uploads, int peers);
void       gui_drawer_update_summary(const char *summary_line);

#endif /* GUI_DRAWER_H */
