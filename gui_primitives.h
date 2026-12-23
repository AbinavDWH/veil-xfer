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

#ifndef GUI_PRIMITIVES_H
#define GUI_PRIMITIVES_H

#include "app.h"

/* ── Track A: Locked Design Token Constants ────────────────── */
#define VX_COLOR_CANVAS       "#F6F7F9"
#define VX_COLOR_SURFACE      "#FFFFFF"
#define VX_COLOR_AMBER        "#EA8C00"
#define VX_COLOR_AMBER_TINT   "#FEF6E7"
#define VX_COLOR_GREEN        "#1E7E34"
#define VX_COLOR_GREEN_TINT   "#E9F5EC"
#define VX_COLOR_RED          "#DC2626"
#define VX_COLOR_RED_TINT     "#FEF2F2"
#define VX_COLOR_BORDER       "#E5E7EB"
#define VX_COLOR_TEXT         "#111827"
#define VX_COLOR_TEXT_MUTED   "#6B7280"

/* ── Spring Physics Standards (stiffness 380, damping 30) ──── */
#define VX_SPRING_STIFFNESS   380.0
#define VX_SPRING_DAMPING     30.0
#define VX_SPRING_MASS        0.8

typedef enum {
    VX_BADGE_GREEN = 0,
    VX_BADGE_AMBER,
    VX_BADGE_RED,
    VX_BADGE_NEUTRAL
} VxBadgeTone;

typedef enum {
    VX_PULSE_OFFLINE = 0,
    VX_PULSE_READY,
    VX_PULSE_STARTING,
    VX_PULSE_ACTIVE,
    VX_PULSE_ERROR
} VxPulseState;

/* Check GTK reduced-motion preference */
gboolean vx_animations_enabled(void);

/* ── Reusable Micro-Components ─────────────────────────────── */

/* Monospace cryptographic pill badge (AES-256-GCM, RSA-4096, etc.) */
GtkWidget *vx_crypto_badge_new(const char *text, VxBadgeTone tone);
void       vx_crypto_badge_set(GtkWidget *badge, const char *text,
                               VxBadgeTone tone);

/* Animated breathing status dot (Cairo) */
GtkWidget *vx_status_pulse_new(VxPulseState state, int size_px);
void       vx_status_pulse_set_state(GtkWidget *pulse, VxPulseState state);

/* Crisp button constructor with style class */
GtkWidget *vx_btn_new(const char *label, const char *style_class);
GtkWidget *vx_icon_btn_new(const char *icon_name, const char *label,
                           const char *style_class);

/* Unified page header (Title + Forest Green subtitle + optional trailing) */
GtkWidget *vx_page_header_new(const char *title, const char *subtitle,
                              GtkWidget *trailing);

/* Crisp card container (#FFFFFF, 12px radius, 1px #E5E7EB border) */
GtkWidget *vx_card_new(int padding_px);

/* File-type symbolic icon name helper */
const char *vx_file_icon_name(const char *filename, int is_dir);

/* ── Rich Animated Transfer Bar ────────────────────────────── */
GtkWidget *vx_transfer_bar_new(void);
void       vx_transfer_bar_update(GtkWidget *bar, double fraction,
                                  const char *phase_text,
                                  const char *speed_text,
                                  const char *eta_text);
double     vx_transfer_bar_get_fraction(GtkWidget *bar);

/* ── QR Code Card Widget (Cairo + libqrencode if available) ── */
GtkWidget *vx_qr_widget_new(int size_px);
void       vx_qr_widget_set_text(GtkWidget *qr, const char *text);

/* ── Damped Harmonic Spring Animator (60fps frame clock) ───── */
typedef struct VxSpring VxSpring;
typedef void (*VxSpringCallback)(double value, gboolean done, gpointer data);

VxSpring *vx_spring_new(GtkWidget *host, double initial,
                        double stiffness, double damping, double mass,
                        VxSpringCallback cb, gpointer data);
void      vx_spring_set_target(VxSpring *sp, double target);
double    vx_spring_get_value(const VxSpring *sp);
void      vx_spring_free(VxSpring *sp);

#endif /* GUI_PRIMITIVES_H */
