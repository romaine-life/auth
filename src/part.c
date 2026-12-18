// auth as a part of the world (auth.h): its save, which lists the sockets it listens at, so the next
// build serves at the same ports with no client turned away. It is written as auth starts to serve and
// holds nothing that changes after, so it is already whole at a pause.
#include "auth_internal.h"

#include <save.h>

#include "auth_save/save.h"
#include "auth_save/save.inc"

struct auth_part {
    struct auth_role_host host;
    struct save_file save;
    struct auth_save *saved; // as read at the start
    uint64_t tokens[AUTH_PORTS];
};

enum status auth_part_open(const struct auth_role_host *host, struct auth_part **out, struct error *err) {
    *out = nullptr;
    struct auth_part *p = ALLOC_ZEROED(alloc_heap(), struct auth_part, 1);
    p->host = *host;
    bool held = false;
    enum status st = host->save.len > 0
                         ? save_open_at(host->save, auth_save_declaration, &p->save, &held, err)
                         : save_open(STR("auth"), auth_save_declaration, &p->save, &held, err);
    if (st != status_ok) {
        ALLOC_DROP(alloc_heap(), p, 1);
        return status_failed;
    }
    p->saved = lang_new(alloc_heap(), &auth_save_desc);
    enum save_got got;
    if (save_read(&p->save, alloc_heap(), &auth_save_desc, p->saved, &got, err) != status_ok) {
        auth_part_close(p);
        return status_failed;
    }
    *out = p;
    return status_ok;
}

void auth_part_close(struct auth_part *p) {
    if (p == nullptr) {
        return;
    }
    for (size_t i = 0; i < AUTH_PORTS; i++) {
        if (p->tokens[i] != 0) {
            save_handle_forget(&p->save, p->tokens[i]);
        }
    }
    lang_free(alloc_heap(), &auth_save_desc, p->saved);
    save_close(&p->save);
    ALLOC_DROP(alloc_heap(), p, 1);
}

bool auth_part_take(struct auth_part *p, enum auth_port which, uint16_t port, str bind, struct decl_door_open *out) {
    const struct auth_listening *l = p == nullptr                ? nullptr
                                     : which == auth_port_main ? p->saved->main
                                     : which == auth_port_pc   ? p->saved->pc
                                                               : p->saved->gateway;
    struct platform_handle h;
    if (l == nullptr || l->listener == nullptr || l->port != port || !str_eq(l->bind, bind) ||
        !save_handle_take(&p->save, l->listener->token, platform_handle_socket, &h)) {
        return false;
    }
    p->tokens[which] = l->listener->token;
    *out = (struct decl_door_open){.sockets = {h.value, -1}, .len = 1, .port = (uint16_t)l->at};
    return true;
}

// Keeps s's socket for a move, into l and its handle.
STATUS static enum status part_keep(struct auth_part *p, enum auth_port which, struct serve_server *s, uint16_t port,
                                    str bind, struct auth_listening *l, struct auth_save_handle *handle,
                                    struct error *err) {
    intptr_t sockets[2];
    if (serve_sockets(s, sockets) == 0) {
        error_set(err, "auth serves at no socket");
        return status_failed;
    }
    if (p->tokens[which] == 0 &&
        save_handle_keep(&p->save, (struct platform_handle){platform_handle_socket, sockets[0]}, &p->tokens[which],
                         err) != status_ok) {
        return status_failed;
    }
    *handle = (struct auth_save_handle){.token = p->tokens[which], .kind = platform_handle_socket};
    *l = (struct auth_listening){
        .port = port, .bind = bind, .at = s->port, .listener = handle};
    return status_ok;
}

enum status auth_part_serving(struct auth_part *p, struct serve_server *const servers[static AUTH_PORTS],
                              const uint16_t ports[static AUTH_PORTS], str bind, struct error *err) {
    if (p == nullptr) {
        return status_ok;
    }
    struct auth_listening l[AUTH_PORTS];
    struct auth_save_handle handles[AUTH_PORTS];
    struct auth_save save = {};
    struct auth_listening **slots[AUTH_PORTS] = {&save.main, &save.pc, &save.gateway};
    for (size_t i = 0; i < AUTH_PORTS; i++) {
        if (servers[i] == nullptr) {
            continue;
        }
        if (part_keep(p, (enum auth_port)i, servers[i], ports[i], bind, &l[i], &handles[i], err) != status_ok) {
            return status_failed;
        }
        *slots[i] = &l[i];
    }
    if (save_write(&p->save, &auth_save_desc, &save, err) != status_ok) {
        return status_failed;
    }
    p->host.up(p->host.ctx);
    return status_ok;
}

void auth_part_ended(struct auth_part *p) {
    if (p != nullptr) {
        p->host.ended(p->host.ctx);
    }
}
