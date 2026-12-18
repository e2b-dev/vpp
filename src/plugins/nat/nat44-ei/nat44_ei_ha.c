/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2019 Cisco and/or its affiliates.
 */

//#include <vnet/fib/fib_source.h>
#include <vnet/api_errno.h>
#include <vnet/fib/fib_table.h>
#include <vnet/udp/udp_local.h>
#include <vppinfra/atomics.h>

#include <nat/lib/log.h>

#include <nat/nat44-ei/nat44_ei.h>
#include <nat/nat44-ei/nat44_ei_ha.h>
#include <nat/nat44-ei/nat44_ei_inlines.h>

/* number of retries */
#define NAT_HA_RETRIES 3

#define foreach_nat_ha_counter           \
_(RECV_ADD, "add-event-recv", 0)         \
_(RECV_DEL, "del-event-recv", 1)         \
_(RECV_REFRESH, "refresh-event-recv", 2) \
_(SEND_ADD, "add-event-send", 3)         \
_(SEND_DEL, "del-event-send", 4)         \
_(SEND_REFRESH, "refresh-event-send", 5) \
_(RECV_ACK, "ack-recv", 6)               \
_(SEND_ACK, "ack-send", 7)               \
_(RETRY_COUNT, "retry-count", 8)         \
_(MISSED_COUNT, "missed-count", 9)

/* NAT HA protocol version */
#define NAT_HA_VERSION 0x01
#define NAT_HA_ORDERED_VERSION 0x02
#define NAT_HA_ORDERED_MAX_PENDING 4096

/* NAT HA protocol flags */
#define NAT_HA_FLAG_ACK 0x01

/* NAT HA event types */
typedef enum
{
  NAT_HA_ADD = 1,
  NAT_HA_DEL,
  NAT_HA_REFRESH,
  NAT_HA_SNAPSHOT_END,
  NAT_HA_HEARTBEAT,
  NAT_HA_SNAPSHOT_ADD,
} nat_ha_event_type_t;

/* NAT HA protocol header */
typedef struct
{
  /* version */
  u8 version;
  /* flags */
  u8 flags;
  /* event count */
  u16 count;
  /* sequence number */
  u32 sequence_number;
  /* thread index where events originated */
  u32 thread_index;
} __attribute__ ((packed)) nat_ha_message_header_t;

/* v2 retains the legacy worker index layout and carries a separate epoch. */
typedef struct
{
  nat_ha_message_header_t header;
  u32 epoch;
} __attribute__ ((packed)) nat_ha_ordered_header_t;

/* NAT HA protocol event data */
typedef struct
{
  /* event type */
  u8 event_type;
  /* session data */
  u8 protocol;
  u16 flags;
  u32 in_addr;
  u32 out_addr;
  u16 in_port;
  u16 out_port;
  u32 eh_addr;
  u32 ehn_addr;
  u16 eh_port;
  u16 ehn_port;
  u32 fib_index;
  u32 total_pkts;
  u64 total_bytes;
} __attribute__ ((packed)) nat_ha_event_t;

typedef enum
{
#define _(N, s, v) NAT_HA_COUNTER_##N = v,
  foreach_nat_ha_counter
#undef _
  NAT_HA_N_COUNTERS
} nat_ha_counter_t;

/* data waiting for ACK */
typedef struct
{
  /* sequence number */
  u32 seq;
  /* retry count */
  u32 retry_count;
  /* next retry time */
  f64 retry_timer;
  /* 1 if HA resync */
  u8 is_resync;
  /* packet data */
  u8 *data;
} nat_ha_resend_entry_t;

/* per thread data */
typedef struct
{
  /* buffer under construction */
  vlib_buffer_t *state_sync_buffer;
  /* frame containing NAT HA buffers */
  vlib_frame_t *state_sync_frame;
  /* number of events */
  u16 state_sync_count;
  /* next event offset */
  u32 state_sync_next_event_offset;
  /* data waiting for ACK */
  nat_ha_resend_entry_t *resend_queue;
} nat_ha_per_thread_data_t;

/* NAT HA settings */
typedef struct nat_ha_main_s
{
  u8 enabled;
  /* local IP address and UDP port */
  ip4_address_t src_ip_address;
  u16 src_port;
  /* failvoer IP address and UDP port */
  ip4_address_t dst_ip_address;
  u16 dst_port;
  /* path MTU between local and failover */
  u32 state_sync_path_mtu;
  /* number of seconds after which to send session counters refresh */
  u32 session_refresh_interval;
  /* counters */
  vlib_simple_counter_main_t counters[NAT_HA_N_COUNTERS];
  /* sequence number counter */
  u32 sequence_number;
  /* Ordered streams are confined to main-thread, single-FIB mode. */
  u32 tx_epoch;
  u32 next_tx_epoch;
  u32 rx_epoch;
  u32 rx_next;
  ip4_address_t rx_peer;
  u16 rx_peer_port;
  u8 rx_ready;
  u8 rx_failed;
  u8 tx_failed;
  f64 rx_last_apply;
  /* 1 if resync in progress */
  u8 in_resync;
  /* number of remaing ACK for resync */
  u32 resync_ack_count;
  /* number of missed ACK for resync */
  u32 resync_ack_missed;
  /* resync data */
  nat_ha_resync_event_cb_t event_callback;
  u32 client_index;
  u32 pid;
  /* per thread data */
  u32 num_workers;
  nat_ha_per_thread_data_t *per_thread_data;

  u32 ha_handoff_node_index;
  u32 ha_process_node_index;
  u32 ha_worker_node_index;
  u32 ha_node_index;

  /* Worker handoff queue index. */
  u32 fq_index;
} nat_ha_main_t;

nat_ha_main_t nat_ha_main;

static_always_inline int
nat44_ei_ha_sadd (ip4_address_t *in_addr, u16 in_port, ip4_address_t *out_addr,
		  u16 out_port, ip4_address_t *eh_addr, u16 eh_port,
		  ip4_address_t *ehn_addr, u16 ehn_port, u8 proto,
		  u32 fib_index, u16 flags, u32 thread_index, u8 ordered,
		  f64 age)
{
  nat44_ei_main_t *nm = &nat44_ei_main;
  nat44_ei_main_per_thread_data_t *tnm = &nm->per_thread_data[thread_index];
  nat44_ei_user_t *u;
  nat44_ei_session_t *s;
  clib_bihash_kv_8_8_t kv, value;
  vlib_main_t *vm = vlib_get_main ();
  f64 now = vlib_time_now (vm);
  nat44_ei_outside_fib_t *outside_fib;
  u32 outside_fib_index = nm->outside_fib_index;
  u8 dynamic_mapping = !(flags & NAT44_EI_SESSION_FLAG_STATIC_MAPPING);
  fib_node_index_t fei = FIB_NODE_INDEX_INVALID;
  fib_prefix_t pfx = {
    .fp_proto = FIB_PROTOCOL_IP4,
    .fp_len = 32,
    .fp_addr = {
		.ip4.as_u32 = eh_addr->as_u32,
		},
  };

  switch (vec_len (nm->outside_fibs))
    {
    case 0:
      break;
    case 1:
      outside_fib_index = nm->outside_fibs[0].fib_index;
      break;
    default:
      vec_foreach (outside_fib, nm->outside_fibs)
	{
	  fei = fib_table_lookup (outside_fib->fib_index, &pfx);
	  if (FIB_NODE_INDEX_INVALID != fei)
	    {
	      if (fib_entry_get_resolving_interface (fei) != ~0)
		{
		  outside_fib_index = outside_fib->fib_index;
		  break;
		}
	    }
	}
      break;
    }
  if (ordered)
    {
      init_nat_k (&kv, *in_addr, in_port, fib_index, proto);
      if (!clib_bihash_search_8_8 (&nm->in2out, &kv, &value))
        return -1;
      init_nat_k (&kv, *out_addr, out_port, outside_fib_index, proto);
      if (!clib_bihash_search_8_8 (&nm->out2in, &kv, &value) ||
          nat44_ei_maximum_sessions_exceeded (nm, thread_index))
        return -1;
    }

  if (dynamic_mapping && nat44_ei_set_outside_address_and_port (
                           nm->addresses, thread_index, *out_addr, out_port, proto))
    return -1;

  u = nat44_ei_user_get_or_create (nm, in_addr, fib_index, thread_index);
  if (!u)
    goto free_port;
  if (ordered && u->nsessions + u->nstaticsessions >=
                   nm->max_translations_per_user)
    goto free_port;

  s = nat44_ei_session_alloc_or_recycle (nm, u, thread_index, now);
  if (!s)
    goto free_port;

  s->out2in.addr = *out_addr;
  s->out2in.port = out_port;
  s->out2in.fib_index = outside_fib_index;
  s->nat_proto = proto;
  s->last_heard = now - age;
  s->flags = flags;
  s->ext_host_addr = *eh_addr;
  s->ext_host_port = eh_port;
  s->ext_host_nat_addr = *ehn_addr;
  s->ext_host_nat_port = ehn_port;
  nat44_ei_user_session_increment (nm, u, !dynamic_mapping);

  s->in2out.addr = *in_addr;
  s->in2out.port = in_port;
  s->in2out.fib_index = fib_index;
  init_nat_o2i_kv (&kv, s, thread_index, s - tnm->sessions);
  if (clib_bihash_add_del_8_8 (&nm->out2in, &kv, 1))
    goto delete_session;
  init_nat_i2o_kv (&kv, s, thread_index, s - tnm->sessions);
  if (clib_bihash_add_del_8_8 (&nm->in2out, &kv, 1))
    {
      init_nat_o2i_k (&kv, s);
      clib_bihash_add_del_8_8 (&nm->out2in, &kv, 0);
      goto delete_session;
    }
  return 0;

delete_session:
  nat44_ei_delete_session (nm, s, thread_index);
free_port:
  if (dynamic_mapping)
    nat44_ei_free_outside_address_and_port (nm->addresses, thread_index,
                                          out_addr, out_port, proto);
  return -1;
}

static_always_inline void
nat44_ei_ha_sdel (ip4_address_t *out_addr, u16 out_port,
		  ip4_address_t *eh_addr, u16 eh_port, u8 proto, u32 fib_index,
		  u32 thread_index)
{
  nat44_ei_main_t *nm = &nat44_ei_main;
  clib_bihash_kv_8_8_t kv, value;
  nat44_ei_session_t *s;
  nat44_ei_main_per_thread_data_t *tnm;

  init_nat_k (&kv, *out_addr, out_port, fib_index, proto);
  if (clib_bihash_search_8_8 (&nm->out2in, &kv, &value))
    return;

  ASSERT (thread_index == nat_value_get_thread_index (&value));
  tnm = vec_elt_at_index (nm->per_thread_data, thread_index);
  s = pool_elt_at_index (tnm->sessions, nat_value_get_session_index (&value));
  nat44_ei_free_session_data_v2 (nm, s, thread_index, 1);
  nat44_ei_delete_session (nm, s, thread_index);
}

static_always_inline void
nat44_ei_ha_sref (ip4_address_t *out_addr, u16 out_port,
		  ip4_address_t *eh_addr, u16 eh_port, u8 proto, u32 fib_index,
		  u32 total_pkts, u64 total_bytes, f64 now,
		  u32 thread_index)
{
  nat44_ei_main_t *nm = &nat44_ei_main;
  clib_bihash_kv_8_8_t kv, value;
  nat44_ei_session_t *s;
  nat44_ei_main_per_thread_data_t *tnm;

  tnm = vec_elt_at_index (nm->per_thread_data, thread_index);

  init_nat_k (&kv, *out_addr, out_port, fib_index, proto);
  if (clib_bihash_search_8_8 (&nm->out2in, &kv, &value))
    return;

  s = pool_elt_at_index (tnm->sessions, nat_value_get_session_index (&value));
  s->total_pkts = total_pkts;
  s->total_bytes = total_bytes;
  s->last_heard = now;
  nat44_ei_session_update_lru (nm, s, thread_index);
}

static void
nat_ha_resync_fin (void)
{
  nat44_ei_main_t *nm = &nat44_ei_main;
  nat_ha_main_t *ha = &nat_ha_main;

  /* if no more resync ACK remainig we are done */
  if (!ha->in_resync || ha->resync_ack_count)
    return;

  ha->in_resync = 0;
  if (ha->tx_failed && !ha->resync_ack_missed)
    ha->resync_ack_missed = 1;
  if (ha->resync_ack_missed)
    {
      nat_elog_info (nm, "resync completed with result FAILED");
    }
  else
    {
      nat_elog_info (nm, "resync completed with result SUCCESS");
    }
  if (ha->event_callback)
    ha->event_callback (ha->client_index, ha->pid, ha->resync_ack_missed);
}

/* cache HA NAT data waiting for ACK */
static int
nat_ha_resend_queue_add (vlib_main_t *vm, u32 seq, u8 *data, u16 data_len,
			 u8 is_resync, u32 vlib_thread_index)
{
  nat_ha_main_t *ha = &nat_ha_main;
  nat_ha_per_thread_data_t *td = &ha->per_thread_data[vlib_thread_index];
  nat_ha_resend_entry_t *entry;
  f64 now = vlib_time_now (vm);

  vec_add2 (td->resend_queue, entry, 1);
  clib_memset (entry, 0, sizeof (*entry));
  entry->retry_timer = now + 2.0;
  entry->seq = seq;
  entry->is_resync = is_resync;
  vec_add (entry->data, data, data_len);

  return 0;
}

static_always_inline void
nat_ha_ack_recv (u32 seq, u32 thread_index)
{
  nat44_ei_main_t *nm = &nat44_ei_main;
  nat_ha_main_t *ha = &nat_ha_main;
  nat_ha_per_thread_data_t *td = &ha->per_thread_data[thread_index];
  u32 i;

  vec_foreach_index (i, td->resend_queue)
  {
    if (td->resend_queue[i].seq != seq)
      continue;

    vlib_increment_simple_counter (&ha->counters[NAT_HA_COUNTER_RECV_ACK],
				   thread_index, 0, 1);
    /* ACK received remove cached data */
    if (td->resend_queue[i].is_resync)
      {
	clib_atomic_fetch_sub (&ha->resync_ack_count, 1);
	nat_ha_resync_fin ();
      }
    vec_free (td->resend_queue[i].data);
    vec_del1 (td->resend_queue, i);
    nat_elog_debug_X1 (nm, "ACK for seq %d received", "i4",
		       clib_net_to_host_u32 (seq));

    return;
  }
}

/* scan non-ACKed HA NAT for retry */
static void
nat_ha_resend_scan (vlib_main_t *vm, u32 thread_index)
{
  nat44_ei_main_t *nm = &nat44_ei_main;
  nat_ha_main_t *ha = &nat_ha_main;
  nat_ha_per_thread_data_t *td = &ha->per_thread_data[thread_index];
  u32 i, *to_delete = 0;
  vlib_buffer_t *b = 0;
  vlib_frame_t *f;
  u32 bi, *to_next;
  ip4_header_t *ip;
  f64 now = vlib_time_now (vm);

  vec_foreach_index (i, td->resend_queue)
  {
    if (td->resend_queue[i].retry_timer > now)
      continue;

    /* maximum retry reached delete cached data */
    if (td->resend_queue[i].retry_count >= NAT_HA_RETRIES)
      {
        if (ha->tx_epoch)
          ha->tx_failed = 1;
	nat_elog_notice_X1 (nm, "seq %d missed", "i4",
			    clib_net_to_host_u32 (td->resend_queue[i].seq));
	if (td->resend_queue[i].is_resync)
	  {
	    clib_atomic_fetch_add (&ha->resync_ack_missed, 1);
	    clib_atomic_fetch_sub (&ha->resync_ack_count, 1);
	    nat_ha_resync_fin ();
	  }
	vec_add1 (to_delete, i);
	vlib_increment_simple_counter (&ha->counters
				       [NAT_HA_COUNTER_MISSED_COUNT],
				       thread_index, 0, 1);
	continue;
      }

    /* retry to send non-ACKed data */
    nat_elog_debug_X1 (nm, "state sync seq %d resend", "i4",
		       clib_net_to_host_u32 (td->resend_queue[i].seq));
    td->resend_queue[i].retry_count++;
    vlib_increment_simple_counter (&ha->counters[NAT_HA_COUNTER_RETRY_COUNT],
				   thread_index, 0, 1);
    if (vlib_buffer_alloc (vm, &bi, 1) != 1)
      {
	nat_elog_warn (nm, "HA NAT state sync can't allocate buffer");
	break;
      }
    b = vlib_get_buffer (vm, bi);
    b->current_length = vec_len (td->resend_queue[i].data);
    b->flags |= VLIB_BUFFER_TOTAL_LENGTH_VALID;
    b->flags |= VNET_BUFFER_F_LOCALLY_ORIGINATED;
    vnet_buffer (b)->sw_if_index[VLIB_RX] = 0;
    vnet_buffer (b)->sw_if_index[VLIB_TX] = 0;
    ip = vlib_buffer_get_current (b);
    clib_memcpy (ip, td->resend_queue[i].data,
		 vec_len (td->resend_queue[i].data));
    f = vlib_get_frame_to_node (vm, ip4_lookup_node.index);
    to_next = vlib_frame_vector_args (f);
    to_next[0] = bi;
    f->n_vectors = 1;
    vlib_put_frame_to_node (vm, ip4_lookup_node.index, f);
    td->resend_queue[i].retry_timer = now + 2.0;
  }

  while (vec_len (to_delete))
    {
      u32 index = vec_pop (to_delete);
      vec_free (td->resend_queue[index].data);
      vec_del1 (td->resend_queue, index);
    }
  vec_free (to_delete);
}

void
nat_ha_enable ()
{
  nat_ha_main_t *ha = &nat_ha_main;
  ha->enabled = 1;
}

void
nat_ha_disable ()
{
  nat_ha_main_t *ha = &nat_ha_main;
  ha->dst_port = 0;
  ha->enabled = 0;
}

void
nat_ha_set_node_indexes (nat_ha_main_t *ha, vlib_main_t *vm)
{
  vlib_node_t *node;

  node = vlib_get_node_by_name (vm, (u8 *) "nat44-ei-ha-handoff");
  ha->ha_handoff_node_index = node->index;
  node = vlib_get_node_by_name (vm, (u8 *) "nat44-ei-ha-process");
  ha->ha_process_node_index = node->index;
  node = vlib_get_node_by_name (vm, (u8 *) "nat44-ei-ha-worker");
  ha->ha_worker_node_index = node->index;
  node = vlib_get_node_by_name (vm, (u8 *) "nat44-ei-ha");
  ha->ha_node_index = node->index;
}

void
nat_ha_init (vlib_main_t * vm, u32 num_workers, u32 num_threads)
{
  nat_ha_main_t *ha = &nat_ha_main;
  clib_memset (ha, 0, sizeof (*ha));

  nat_ha_set_node_indexes (ha, vm);

  ha->fq_index = ~0;

  ha->num_workers = num_workers;
  vec_validate (ha->per_thread_data, num_threads);

#define _(N, s, v)                                                            \
  ha->counters[v].name = s;                                                   \
  ha->counters[v].stat_segment_name = "/nat44-ei/ha/" s;                      \
  vlib_validate_simple_counter (&ha->counters[v], 0);                         \
  vlib_zero_simple_counter (&ha->counters[v], 0);
  foreach_nat_ha_counter
#undef _
}

int
nat_ha_set_listener (vlib_main_t *vm, ip4_address_t *addr, u16 port,
		     u32 path_mtu)
{
  nat44_ei_main_t *nm = &nat44_ei_main;
  nat_ha_main_t *ha = &nat_ha_main;

  /* unregister previously set UDP port */
  if (ha->src_port)
    udp_unregister_dst_port (vm, ha->src_port, 1);

  ha->src_ip_address.as_u32 = addr->as_u32;
  ha->src_port = port;
  ha->state_sync_path_mtu = path_mtu;

  if (port)
    {
      /* if multiple worker threads first go to handoff node */
      if (ha->num_workers > 1)
	{
	  if (ha->fq_index == ~0)
	  ha->fq_index = vlib_handoff_alloc_queues (&(vlib_handoff_alloc_queues_args_t){
	    .node_index = ha->ha_node_index,
	  });
	  udp_register_dst_port (vm, port, ha->ha_handoff_node_index, 1);
	}
      else
	{
	  udp_register_dst_port (vm, port, ha->ha_node_index, 1);
	}
      nat_elog_info_X1 (nm, "HA listening on port %d for state sync", "i4",
			port);
    }

  return 0;
}

void
nat_ha_get_listener (ip4_address_t * addr, u16 * port, u32 * path_mtu)
{
  nat_ha_main_t *ha = &nat_ha_main;

  addr->as_u32 = ha->src_ip_address.as_u32;
  *port = ha->src_port;
  *path_mtu = ha->state_sync_path_mtu;
}

int
nat_ha_set_failover (vlib_main_t *vm, ip4_address_t *addr, u16 port,
		     u32 session_refresh_interval)
{
  nat_ha_main_t *ha = &nat_ha_main;

  ha->dst_ip_address.as_u32 = addr->as_u32;
  ha->dst_port = port;
  ha->session_refresh_interval = session_refresh_interval;

  vlib_process_signal_event (vm, ha->ha_process_node_index, 1, 0);

  return 0;
}

void
nat_ha_get_failover (ip4_address_t * addr, u16 * port,
		     u32 * session_refresh_interval)
{
  nat_ha_main_t *ha = &nat_ha_main;

  addr->as_u32 = ha->dst_ip_address.as_u32;
  *port = ha->dst_port;
  *session_refresh_interval = ha->session_refresh_interval;
}

static_always_inline int
nat_ha_recv_add (nat_ha_event_t *event, u32 thread_index, u8 ordered)
{
  nat_ha_main_t *ha = &nat_ha_main;
  ip4_address_t in_addr, out_addr, eh_addr, ehn_addr;
  u32 fib_index;
  u16 flags;

  vlib_increment_simple_counter (&ha->counters[NAT_HA_COUNTER_RECV_ADD],
				 thread_index, 0, 1);

  in_addr.as_u32 = event->in_addr;
  out_addr.as_u32 = event->out_addr;
  eh_addr.as_u32 = event->eh_addr;
  ehn_addr.as_u32 = event->ehn_addr;
  fib_index = clib_net_to_host_u32 (event->fib_index);
  flags = clib_net_to_host_u16 (event->flags);

  f64 age = event->event_type == NAT_HA_SNAPSHOT_ADD ?
              clib_net_to_host_u32 (event->total_pkts) / 1000.0 : 0;
  return nat44_ei_ha_sadd (&in_addr, event->in_port, &out_addr, event->out_port,
                         &eh_addr, event->eh_port, &ehn_addr, event->ehn_port,
                         event->protocol, fib_index, flags, thread_index,
                         ordered, age);
}

static_always_inline void
nat_ha_recv_del (nat_ha_event_t * event, u32 thread_index)
{
  nat_ha_main_t *ha = &nat_ha_main;
  ip4_address_t out_addr, eh_addr;
  u32 fib_index;

  vlib_increment_simple_counter (&ha->counters[NAT_HA_COUNTER_RECV_DEL],
				 thread_index, 0, 1);

  out_addr.as_u32 = event->out_addr;
  eh_addr.as_u32 = event->eh_addr;
  fib_index = clib_net_to_host_u32 (event->fib_index);

  nat44_ei_ha_sdel (&out_addr, event->out_port, &eh_addr, event->eh_port,
		    event->protocol, fib_index, thread_index);
}

static_always_inline void
nat_ha_recv_refresh (nat_ha_event_t * event, f64 now, u32 thread_index)
{
  nat_ha_main_t *ha = &nat_ha_main;
  ip4_address_t out_addr, eh_addr;
  u32 fib_index, total_pkts;
  u64 total_bytes;

  vlib_increment_simple_counter (&ha->counters[NAT_HA_COUNTER_RECV_REFRESH],
				 thread_index, 0, 1);

  out_addr.as_u32 = event->out_addr;
  eh_addr.as_u32 = event->eh_addr;
  fib_index = clib_net_to_host_u32 (event->fib_index);
  total_pkts = clib_net_to_host_u32 (event->total_pkts);
  total_bytes = clib_net_to_host_u64 (event->total_bytes);

  nat44_ei_ha_sref (&out_addr, event->out_port, &eh_addr, event->eh_port,
		    event->protocol, fib_index, total_pkts, total_bytes, now,
		    thread_index);
}

/* process received NAT HA event */
static_always_inline void
nat_ha_event_process (nat_ha_event_t * event, f64 now, u32 thread_index)
{
  nat44_ei_main_t *nm = &nat44_ei_main;
  switch (event->event_type)
    {
    case NAT_HA_ADD:
      nat_ha_recv_add (event, thread_index, 0);
      break;
    case NAT_HA_DEL:
      nat_ha_recv_del (event, thread_index);
      break;
    case NAT_HA_REFRESH:
      nat_ha_recv_refresh (event, now, thread_index);
      break;
    default:
      nat_elog_notice_X1 (nm, "Unsupported HA event type %d", "i4",
			  event->event_type);
      break;
    }
}

static inline void
nat_ha_header_create (vlib_buffer_t * b, u32 * offset, u32 thread_index)
{
  nat_ha_main_t *ha = &nat_ha_main;
  nat_ha_message_header_t *h;
  ip4_header_t *ip;
  udp_header_t *udp;
  u32 sequence_number;

  b->current_data = 0;
  b->current_length = sizeof (*ip) + sizeof (*udp) +
                      (ha->tx_epoch ? sizeof (nat_ha_ordered_header_t) : sizeof (*h));
  b->flags |= VLIB_BUFFER_TOTAL_LENGTH_VALID;
  b->flags |= VNET_BUFFER_F_LOCALLY_ORIGINATED;
  vnet_buffer (b)->sw_if_index[VLIB_RX] = 0;
  vnet_buffer (b)->sw_if_index[VLIB_TX] = 0;
  ip = vlib_buffer_get_current (b);
  udp = (udp_header_t *) (ip + 1);
  h = (nat_ha_message_header_t *) (udp + 1);

  /* IP header */
  ip->ip_version_and_header_length = 0x45;
  ip->ttl = 254;
  ip->protocol = IP_PROTOCOL_UDP;
  ip->flags_and_fragment_offset =
    clib_host_to_net_u16 (IP4_HEADER_FLAG_DONT_FRAGMENT);
  ip->src_address.as_u32 = ha->src_ip_address.as_u32;
  ip->dst_address.as_u32 = ha->dst_ip_address.as_u32;
  /* UDP header */
  udp->src_port = clib_host_to_net_u16 (ha->src_port);
  udp->dst_port = clib_host_to_net_u16 (ha->dst_port);
  udp->checksum = 0;

  /* NAT HA protocol header */
  h->version = ha->tx_epoch ? NAT_HA_ORDERED_VERSION : NAT_HA_VERSION;
  h->flags = 0;
  h->count = 0;
  h->thread_index = clib_host_to_net_u32 (thread_index);
  if (ha->tx_epoch)
    ((nat_ha_ordered_header_t *) h)->epoch = clib_host_to_net_u32 (ha->tx_epoch);
  sequence_number = clib_atomic_fetch_add (&ha->sequence_number, 1);
  h->sequence_number = clib_host_to_net_u32 (sequence_number);

  *offset = b->current_length;
}

static inline void
nat_ha_send (vlib_frame_t *f, vlib_buffer_t *b, u8 is_resync,
	     u32 vlib_thread_index)
{
  nat_ha_main_t *ha = &nat_ha_main;
  nat_ha_per_thread_data_t *td = &ha->per_thread_data[vlib_thread_index];
  nat_ha_message_header_t *h;
  ip4_header_t *ip;
  udp_header_t *udp;
  vlib_main_t *vm = vlib_get_main_by_index (vlib_thread_index);

  ip = vlib_buffer_get_current (b);
  udp = ip4_next_header (ip);
  h = (nat_ha_message_header_t *) (udp + 1);

  h->count = clib_host_to_net_u16 (td->state_sync_count);

  ip->length = clib_host_to_net_u16 (b->current_length);
  ip->checksum = ip4_header_checksum (ip);
  udp->length = clib_host_to_net_u16 (b->current_length - sizeof (*ip));

  nat_ha_resend_queue_add (vm, h->sequence_number, (u8 *) ip,
			   b->current_length, is_resync, vlib_thread_index);

  vlib_put_frame_to_node (vm, ip4_lookup_node.index, f);
}

/* add NAT HA protocol event */
static_always_inline void
nat_ha_event_add (nat_ha_event_t *event, u8 do_flush, u32 session_thread_index,
		  u8 is_resync)
{
  nat44_ei_main_t *nm = &nat44_ei_main;
  nat_ha_main_t *ha = &nat_ha_main;
  u32 vlib_thread_index = vlib_get_thread_index ();
  nat_ha_per_thread_data_t *td = &ha->per_thread_data[vlib_thread_index];
  vlib_main_t *vm = vlib_get_main_by_index (vlib_thread_index);
  vlib_buffer_t *b = 0;
  vlib_frame_t *f;
  u32 bi = ~0, offset;

  b = td->state_sync_buffer;

  if (PREDICT_FALSE (ha->tx_epoch &&
                     (ha->tx_failed || (!b && !do_flush &&
                      (vec_len (td->resend_queue) >= NAT_HA_ORDERED_MAX_PENDING ||
                       ha->sequence_number == ~0u)))))
    {
      ha->tx_failed = 1;
      return;
    }

  if (PREDICT_FALSE (b == 0))
    {
      if (do_flush)
	return;

      if (vlib_buffer_alloc (vm, &bi, 1) != 1)
	{
	  nat_elog_warn (nm, "HA NAT state sync can't allocate buffer");
          if (ha->tx_epoch)
            ha->tx_failed = 1;
	  return;
	}

      b = td->state_sync_buffer = vlib_get_buffer (vm, bi);
      clib_memset (vnet_buffer (b), 0, sizeof (*vnet_buffer (b)));
      offset = 0;
    }
  else
    {
      bi = vlib_get_buffer_index (vm, b);
      offset = td->state_sync_next_event_offset;
    }

  f = td->state_sync_frame;
  if (PREDICT_FALSE (f == 0))
    {
      u32 *to_next;
      f = vlib_get_frame_to_node (vm, ip4_lookup_node.index);
      td->state_sync_frame = f;
      to_next = vlib_frame_vector_args (f);
      to_next[0] = bi;
      f->n_vectors = 1;
    }

  if (PREDICT_FALSE (td->state_sync_count == 0))
    nat_ha_header_create (b, &offset, session_thread_index);

  if (PREDICT_TRUE (do_flush == 0))
    {
      clib_memcpy_fast (b->data + offset, event, sizeof (*event));
      offset += sizeof (*event);
      td->state_sync_count++;
      b->current_length += sizeof (*event);

      switch (event->event_type)
	{
	case NAT_HA_ADD:
	  vlib_increment_simple_counter (
	    &ha->counters[NAT_HA_COUNTER_SEND_ADD], vlib_thread_index, 0, 1);
	  break;
	case NAT_HA_DEL:
	  vlib_increment_simple_counter (
	    &ha->counters[NAT_HA_COUNTER_SEND_DEL], vlib_thread_index, 0, 1);
	  break;
	case NAT_HA_REFRESH:
	  vlib_increment_simple_counter (
	    &ha->counters[NAT_HA_COUNTER_SEND_REFRESH], vlib_thread_index, 0,
	    1);
	  break;
	default:
	  break;
	}
    }

  if (PREDICT_FALSE
      (do_flush || offset + (sizeof (*event)) > ha->state_sync_path_mtu))
    {
      nat_ha_send (f, b, is_resync, vlib_thread_index);
      td->state_sync_buffer = 0;
      td->state_sync_frame = 0;
      td->state_sync_count = 0;
      offset = 0;
      if (is_resync)
	{
	  clib_atomic_fetch_add (&ha->resync_ack_count, 1);
	}
    }

  td->state_sync_next_event_offset = offset;
}

#define skip_if_disabled()          \
do {                                \
  nat_ha_main_t *ha = &nat_ha_main; \
  if (PREDICT_TRUE (!ha->dst_port)) \
    return;                         \
} while (0)

void
nat_ha_flush (u8 is_resync)
{
  skip_if_disabled ();
  nat_ha_event_add (0, 1, 0, is_resync);
}

void
nat_ha_sadd (ip4_address_t * in_addr, u16 in_port, ip4_address_t * out_addr,
	     u16 out_port, ip4_address_t * eh_addr, u16 eh_port,
	     ip4_address_t * ehn_addr, u16 ehn_port, u8 proto, u32 fib_index,
	     u16 flags, u32 thread_index, u8 is_resync)
{
  nat_ha_event_t event;

  skip_if_disabled ();

  clib_memset (&event, 0, sizeof (event));
  event.event_type = NAT_HA_ADD;
  event.flags = clib_host_to_net_u16 (flags);
  event.in_addr = in_addr->as_u32;
  event.in_port = in_port;
  event.out_addr = out_addr->as_u32;
  event.out_port = out_port;
  event.eh_addr = eh_addr->as_u32;
  event.eh_port = eh_port;
  event.ehn_addr = ehn_addr->as_u32;
  event.ehn_port = ehn_port;
  event.fib_index = clib_host_to_net_u32 (fib_index);
  event.protocol = proto;
  nat_ha_event_add (&event, 0, thread_index, is_resync);
}

void
nat_ha_sdel (ip4_address_t *out_addr, u16 out_port, ip4_address_t *eh_addr,
	     u16 eh_port, u8 proto, u32 fib_index, u32 session_thread_index)
{
  nat_ha_event_t event;

  skip_if_disabled ();

  clib_memset (&event, 0, sizeof (event));
  event.event_type = NAT_HA_DEL;
  event.out_addr = out_addr->as_u32;
  event.out_port = out_port;
  event.eh_addr = eh_addr->as_u32;
  event.eh_port = eh_port;
  event.fib_index = clib_host_to_net_u32 (fib_index);
  event.protocol = proto;
  nat_ha_event_add (&event, 0, session_thread_index, 0);
}

void
nat_ha_sref (ip4_address_t * out_addr, u16 out_port, ip4_address_t * eh_addr,
	     u16 eh_port, u8 proto, u32 fib_index, u32 total_pkts,
	     u64 total_bytes, u32 thread_index, f64 * last_refreshed, f64 now)
{
  nat_ha_main_t *ha = &nat_ha_main;
  nat_ha_event_t event;

  skip_if_disabled ();

  if ((*last_refreshed + ha->session_refresh_interval) > now)
    return;

  *last_refreshed = now;
  clib_memset (&event, 0, sizeof (event));
  event.event_type = NAT_HA_REFRESH;
  event.out_addr = out_addr->as_u32;
  event.out_port = out_port;
  event.eh_addr = eh_addr->as_u32;
  event.eh_port = eh_port;
  event.fib_index = clib_host_to_net_u32 (fib_index);
  event.protocol = proto;
  event.total_pkts = clib_host_to_net_u32 (total_pkts);
  event.total_bytes = clib_host_to_net_u64 (total_bytes);
  nat_ha_event_add (&event, 0, thread_index, 0);
}

static_always_inline u8
plugin_enabled ()
{
  nat_ha_main_t *ha = &nat_ha_main;
  return ha->enabled;
}

/* per thread process waiting for interrupt */
static uword
nat_ha_worker_fn (vlib_main_t * vm, vlib_node_runtime_t * rt,
		  vlib_frame_t * f)
{
  u32 thread_index = vm->thread_index;

  if (plugin_enabled () == 0)
    return 0;

  /* Send a liveness record even when no session produced a delta. */
  nat_ha_main_t *ha = &nat_ha_main;
  if (ha->tx_epoch && ha->dst_port && !ha->tx_failed &&
      !ha->per_thread_data[thread_index].state_sync_buffer)
    {
      nat_ha_event_t heartbeat = { .event_type = NAT_HA_HEARTBEAT };
      nat_ha_event_add (&heartbeat, 0, thread_index, 0);
    }
  nat_ha_event_add (0, 1, thread_index, 0);
  /* scan if we need to resend some non-ACKed data */
  nat_ha_resend_scan (vm, thread_index);
  return 0;
}

VLIB_REGISTER_NODE (nat_ha_worker_node) = {
  .function = nat_ha_worker_fn,
  .type = VLIB_NODE_TYPE_INPUT,
  .state = VLIB_NODE_STATE_INTERRUPT,
  .name = "nat44-ei-ha-worker",
};

/* periodically send interrupt to each thread */
static uword
nat_ha_process (vlib_main_t * vm, vlib_node_runtime_t * rt, vlib_frame_t * f)
{
  nat44_ei_main_t *nm = &nat44_ei_main;
  nat_ha_main_t *ha = &nat_ha_main;
  uword event_type;
  uword *event_data = 0;
  u32 ti;

  vlib_process_wait_for_event (vm);
  event_type = vlib_process_get_events (vm, &event_data);
  if (event_type)
    nat_elog_info (nm, "nat44-ei-ha-process: bogus kickoff event received");
  vec_reset_length (event_data);

  while (1)
    {
      vlib_process_wait_for_event_or_clock (vm, 1.0);
      event_type = vlib_process_get_events (vm, &event_data);
      vec_reset_length (event_data);
      for (ti = 0; ti < vlib_get_n_threads (); ti++)
	{
	  if (ti >= vec_len (ha->per_thread_data))
	    continue;

	  vlib_node_set_interrupt_pending (vlib_get_main_by_index (ti),
					   nat_ha_worker_node.index);
	}
    }

  return 0;
}

VLIB_REGISTER_NODE (nat_ha_process_node) = {
  .function = nat_ha_process,
  .type = VLIB_NODE_TYPE_PROCESS,
  .name = "nat44-ei-ha-process",
};

void
nat_ha_get_resync_status (u8 * in_resync, u32 * resync_ack_missed)
{
  nat_ha_main_t *ha = &nat_ha_main;

  *in_resync = ha->in_resync;
  *resync_ack_missed = ha->resync_ack_missed;
}

typedef struct
{
  ip4_address_t addr;
  u32 event_count;
} nat_ha_trace_t;

static u8 *
format_nat_ha_trace (u8 * s, va_list * args)
{
  CLIB_UNUSED (vlib_main_t * vm) = va_arg (*args, vlib_main_t *);
  CLIB_UNUSED (vlib_node_t * node) = va_arg (*args, vlib_node_t *);
  nat_ha_trace_t *t = va_arg (*args, nat_ha_trace_t *);

  s = format (s, "nat44-ei-ha: %u events from %U", t->event_count,
	      format_ip4_address, &t->addr);

  return s;
}

typedef enum
{
  NAT_HA_NEXT_IP4_LOOKUP,
  NAT_HA_NEXT_DROP,
  NAT_HA_N_NEXT,
} nat_ha_next_t;

#define foreach_nat_ha_error   \
_(PROCESSED, "pkts-processed") \
_(BAD_VERSION, "bad-version")

typedef enum
{
#define _(sym, str) NAT_HA_ERROR_##sym,
  foreach_nat_ha_error
#undef _
    NAT_HA_N_ERROR,
} nat_ha_error_t;

static char *nat_ha_error_strings[] = {
#define _(sym, str) str,
  foreach_nat_ha_error
#undef _
};

/* Only apply the next ordinal. A duplicate is acknowledged, but not applied. */
static int
nat_ha_ordered_apply (nat_ha_message_header_t *header, u16 count, f64 now)
{
  nat_ha_main_t *ha = &nat_ha_main;
  u32 sequence = clib_net_to_host_u32 (header->sequence_number);
  nat_ha_event_t *event = (nat_ha_event_t *) ((nat_ha_ordered_header_t *) header + 1);

  if (ha->rx_failed || !count || sequence > ha->rx_next)
    return -1;
  if (sequence < ha->rx_next)
    return 0;

  while (count--)
    {
      if (event->event_type == NAT_HA_SNAPSHOT_ADD ||
          event->event_type == NAT_HA_ADD || event->event_type == NAT_HA_DEL ||
          event->event_type == NAT_HA_REFRESH)
        {
          if (event->fib_index ||
              (event->protocol != NAT_PROTOCOL_TCP &&
               event->protocol != NAT_PROTOCOL_UDP &&
               event->protocol != NAT_PROTOCOL_ICMP))
            goto failed;
        }
      switch (event->event_type)
        {
        case NAT_HA_SNAPSHOT_ADD:
          if (ha->rx_ready || nat_ha_recv_add (event, 0, 1))
            goto failed;
          break;
        case NAT_HA_SNAPSHOT_END:
          if (ha->rx_ready)
            goto failed;
          ha->rx_ready = 1;
          break;
        case NAT_HA_ADD:
          if (!ha->rx_ready || nat_ha_recv_add (event, 0, 1))
            goto failed;
          break;
        case NAT_HA_DEL:
        case NAT_HA_REFRESH:
        case NAT_HA_HEARTBEAT:
          if (!ha->rx_ready)
            goto failed;
          if (event->event_type != NAT_HA_HEARTBEAT)
            nat_ha_event_process (event, now, 0);
          break;
        default:
          goto failed;
        }
      event++;
    }
  ha->rx_next++;
  ha->rx_last_apply = now;
  return 0;

failed:
  /* A partially applied frame is never promoted or acknowledged. */
  ha->rx_ready = 0;
  ha->rx_failed = 1;
  return -1;
}

/* process received HA NAT protocol messages */
static uword
nat_ha_node_fn (vlib_main_t * vm, vlib_node_runtime_t * node,
		vlib_frame_t * frame)
{
  u32 n_left_from, *from, next_index, *to_next;
  f64 now = vlib_time_now (vm);
  u32 thread_index = vm->thread_index;
  u32 pkts_processed = 0;
  ip4_main_t *i4m = &ip4_main;
  u8 host_config_ttl = i4m->host_config.ttl;
  nat_ha_main_t *ha = &nat_ha_main;

  from = vlib_frame_vector_args (frame);
  n_left_from = frame->n_vectors;
  next_index = node->cached_next_index;

  while (n_left_from > 0)
    {
      u32 n_left_to_next;

      vlib_get_next_frame (vm, node, next_index, to_next, n_left_to_next);

      while (n_left_from > 0 && n_left_to_next > 0)
	{
	  u32 bi0, next0, src_addr0, dst_addr0;;
	  vlib_buffer_t *b0;
	  nat_ha_message_header_t *h0;
	  nat_ha_event_t *e0;
	  u16 event_count0, src_port0, dst_port0, old_len0, payload_len0;
          u16 header_len0 = sizeof (*h0);
	  ip4_header_t *ip0;
	  udp_header_t *udp0;
	  ip_csum_t sum0;

	  bi0 = from[0];
	  to_next[0] = bi0;
	  from += 1;
	  to_next += 1;
	  n_left_from -= 1;
	  n_left_to_next -= 1;

	  b0 = vlib_get_buffer (vm, bi0);
	  h0 = vlib_buffer_get_current (b0);
          payload_len0 = b0->current_length;
	  vlib_buffer_advance (b0, -sizeof (*udp0));
	  udp0 = vlib_buffer_get_current (b0);
	  vlib_buffer_advance (b0, -sizeof (*ip0));
	  ip0 = vlib_buffer_get_current (b0);

	  next0 = NAT_HA_NEXT_DROP;

          if (payload_len0 < sizeof (*h0))
            goto done0;
          u16 udp_length = clib_net_to_host_u16 (udp0->length);
          if (udp_length < sizeof (*udp0) + sizeof (*h0) ||
              udp_length - sizeof (*udp0) > payload_len0)
            goto done0;
          payload_len0 = udp_length - sizeof (*udp0);
          event_count0 = clib_net_to_host_u16 (h0->count);
          if (sizeof (*h0) + event_count0 * sizeof (*e0) > payload_len0)
            goto done0;

          if (h0->version == NAT_HA_ORDERED_VERSION)
            {
              header_len0 = sizeof (nat_ha_ordered_header_t);
              if (thread_index || h0->thread_index ||
                  header_len0 + event_count0 * sizeof (*e0) != payload_len0)
                goto done0;
              u32 epoch = clib_net_to_host_u32 (((nat_ha_ordered_header_t *) h0)->epoch);
              if (h0->flags == NAT_HA_FLAG_ACK)
                {
                  if (!event_count0 && ha->tx_epoch && epoch == ha->tx_epoch &&
                      ip0->src_address.data_u32 == ha->dst_ip_address.as_u32 &&
                      udp0->src_port == clib_host_to_net_u16 (ha->dst_port))
                    nat_ha_ack_recv (h0->sequence_number, thread_index);
                  goto done0;
                }
              if (h0->flags || !ha->rx_epoch || epoch != ha->rx_epoch ||
                  ip0->src_address.data_u32 != ha->rx_peer.as_u32 ||
                  udp0->src_port != clib_host_to_net_u16 (ha->rx_peer_port) ||
                  nat_ha_ordered_apply (h0, event_count0, now))
                goto done0;
              goto ack0;
            }
          if (h0->version != NAT_HA_VERSION || ha->rx_epoch || ha->tx_epoch)
            {
              b0->error = node->errors[NAT_HA_ERROR_BAD_VERSION];
              goto done0;
            }

	  /* ACK for previously send data */
	  if (!event_count0 && (h0->flags & NAT_HA_FLAG_ACK))
	    {
	      nat_ha_ack_recv (h0->sequence_number, thread_index);
	      b0->error = node->errors[NAT_HA_ERROR_PROCESSED];
	      goto done0;
	    }

	  e0 = (nat_ha_event_t *) (h0 + 1);

	  /* process each event */
	  while (event_count0)
	    {
	      nat_ha_event_process (e0, now, thread_index);
	      event_count0--;
	      e0 = (nat_ha_event_t *) ((u8 *) e0 + sizeof (nat_ha_event_t));
	    }

        ack0:
	  next0 = NAT_HA_NEXT_IP4_LOOKUP;
	  pkts_processed++;

	  /* reply with ACK */
	  b0->current_length = sizeof (*ip0) + sizeof (*udp0) + header_len0;

	  src_addr0 = ip0->src_address.data_u32;
	  dst_addr0 = ip0->dst_address.data_u32;
	  ip0->src_address.data_u32 = dst_addr0;
	  ip0->dst_address.data_u32 = src_addr0;
	  old_len0 = ip0->length;
	  ip0->length = clib_host_to_net_u16 (b0->current_length);

	  sum0 = ip0->checksum;
	  sum0 = ip_csum_update (sum0, ip0->ttl, host_config_ttl,
				 ip4_header_t, ttl);
	  ip0->ttl = host_config_ttl;
	  sum0 =
	    ip_csum_update (sum0, old_len0, ip0->length, ip4_header_t,
			    length);
	  ip0->checksum = ip_csum_fold (sum0);

	  udp0->checksum = 0;
	  src_port0 = udp0->src_port;
	  dst_port0 = udp0->dst_port;
	  udp0->src_port = dst_port0;
	  udp0->dst_port = src_port0;
	  udp0->length =
	    clib_host_to_net_u16 (b0->current_length - sizeof (*ip0));

	  h0->flags = NAT_HA_FLAG_ACK;
	  h0->count = 0;
	  vlib_increment_simple_counter (&ha->counters
					 [NAT_HA_COUNTER_SEND_ACK],
					 thread_index, 0, 1);

	done0:
	  if (PREDICT_FALSE ((node->flags & VLIB_NODE_FLAG_TRACE)
			     && (b0->flags & VLIB_BUFFER_IS_TRACED)))
	    {
	      nat_ha_trace_t *t = vlib_add_trace (vm, node, b0, sizeof (*t));
	      ip4_header_t *ip =
		(void *) (b0->data + vnet_buffer (b0)->l3_hdr_offset);
	      t->event_count = payload_len0 >= sizeof (*h0) ?
                clib_net_to_host_u16 (h0->count) : 0;
	      t->addr.as_u32 = ip->src_address.data_u32;
	    }

	  vlib_validate_buffer_enqueue_x1 (vm, node, next_index,
					   to_next, n_left_to_next,
					   bi0, next0);
	}

      vlib_put_next_frame (vm, node, next_index, n_left_to_next);
    }

  vlib_node_increment_counter (vm, ha->ha_node_index, NAT_HA_ERROR_PROCESSED,
			       pkts_processed);

  return frame->n_vectors;
}

VLIB_REGISTER_NODE (nat_ha_node) = {
  .function = nat_ha_node_fn,
  .name = "nat44-ei-ha",
  .vector_size = sizeof (u32),
  .format_trace = format_nat_ha_trace,
  .type = VLIB_NODE_TYPE_INTERNAL,
  .n_errors = ARRAY_LEN (nat_ha_error_strings),
  .error_strings = nat_ha_error_strings,
  .n_next_nodes = NAT_HA_N_NEXT,
  .next_nodes = {
     [NAT_HA_NEXT_IP4_LOOKUP] = "ip4-lookup",
     [NAT_HA_NEXT_DROP] = "error-drop",
  },
};

typedef struct
{
  u32 next_worker_index;
  u8 in2out;
} nat_ha_handoff_trace_t;

#define foreach_nat_ha_handoff_error  \
_(CONGESTION_DROP, "congestion drop") \
_(SAME_WORKER, "same worker")         \
_(DO_HANDOFF, "do handoff")

typedef enum
{
#define _(sym,str) NAT_HA_HANDOFF_ERROR_##sym,
  foreach_nat_ha_handoff_error
#undef _
    NAT_HA_HANDOFF_N_ERROR,
} nat_ha_handoff_error_t;

static char *nat_ha_handoff_error_strings[] = {
#define _(sym,string) string,
  foreach_nat_ha_handoff_error
#undef _
};

static u8 *
format_nat_ha_handoff_trace (u8 * s, va_list * args)
{
  CLIB_UNUSED (vlib_main_t * vm) = va_arg (*args, vlib_main_t *);
  CLIB_UNUSED (vlib_node_t * node) = va_arg (*args, vlib_node_t *);
  nat_ha_handoff_trace_t *t = va_arg (*args, nat_ha_handoff_trace_t *);

  s =
    format (s, "NAT_HA_WORKER_HANDOFF: next-worker %d", t->next_worker_index);

  return s;
}

/* do worker handoff based on thread_index in NAT HA protcol header */
static uword
nat_ha_handoff_node_fn (vlib_main_t * vm, vlib_node_runtime_t * node,
			vlib_frame_t * frame)
{
  nat_ha_main_t *ha = &nat_ha_main;
  vlib_buffer_t *bufs[VLIB_FRAME_SIZE], **b;
  u32 n_enq, n_left_from, *from;
  u16 thread_indices[VLIB_FRAME_SIZE], *ti;
  u32 thread_index = vm->thread_index;
  u32 do_handoff = 0, same_worker = 0;

  from = vlib_frame_vector_args (frame);
  n_left_from = frame->n_vectors;
  vlib_get_buffers (vm, from, bufs, n_left_from);

  b = bufs;
  ti = thread_indices;

  while (n_left_from > 0)
    {
      nat_ha_message_header_t *h0;

      h0 = vlib_buffer_get_current (b[0]);
      ti[0] = clib_net_to_host_u32 (h0->thread_index);

      if (ti[0] != thread_index)
	do_handoff++;
      else
	same_worker++;

      if (PREDICT_FALSE ((node->flags & VLIB_NODE_FLAG_TRACE)
			 && (b[0]->flags & VLIB_BUFFER_IS_TRACED)))
	{
	  nat_ha_handoff_trace_t *t =
	    vlib_add_trace (vm, node, b[0], sizeof (*t));
	  t->next_worker_index = ti[0];
	}

      n_left_from -= 1;
      ti += 1;
      b += 1;
    }

  n_enq =
    vlib_buffer_enqueue_to_thread (vm, node, ha->fq_index, from, thread_indices, frame->n_vectors);

  if (n_enq < frame->n_vectors)
    vlib_node_increment_counter (vm, node->node_index,
				 NAT_HA_HANDOFF_ERROR_CONGESTION_DROP,
				 frame->n_vectors - n_enq);
  vlib_node_increment_counter (vm, node->node_index,
			       NAT_HA_HANDOFF_ERROR_SAME_WORKER, same_worker);
  vlib_node_increment_counter (vm, node->node_index,
			       NAT_HA_HANDOFF_ERROR_DO_HANDOFF, do_handoff);
  return frame->n_vectors;
}

static u8
nat_ha_single_fib (nat44_ei_main_t *nm)
{
  return vlib_get_n_threads () == 1 && nm->enabled && nm->pat &&
         nm->inside_fib_index == 0 && nm->outside_fib_index == 0 &&
         (vec_len (nm->outside_fibs) == 0 ||
          (vec_len (nm->outside_fibs) == 1 && nm->outside_fibs[0].fib_index == 0));
}

int
nat_ha_resync (u32 client_index, u32 pid,
               nat_ha_resync_event_cb_t event_callback)
{
  nat44_ei_main_t *nm = &nat44_ei_main;
  nat_ha_main_t *ha = &nat_ha_main;
  nat_ha_per_thread_data_t *td = &ha->per_thread_data[0];
  nat44_ei_session_t *session;
  nat_ha_resend_entry_t *entry;
  f64 now = vlib_time_now (vlib_get_main ());

  if (!nat_ha_single_fib (nm) || !ha->src_port || !ha->dst_port ||
      !ha->next_tx_epoch || ha->next_tx_epoch <= ha->tx_epoch || ha->in_resync)
    return VNET_API_ERROR_INVALID_VALUE;

  /* No worker can mutate the pool while the main thread sends this cut. */
  pool_foreach (session, nm->per_thread_data[0].sessions)
    {
      if (session->last_heard + nat_session_get_timeout (&nm->timeouts,
             session->nat_proto, session->state) <= now)
        continue;
      if (session->nat_proto == NAT_PROTOCOL_OTHER || session->state ||
          session->in2out.fib_index || session->out2in.fib_index)
        return VNET_API_ERROR_UNIMPLEMENTED;
    }

  /* Flush traffic from the old incarnation before discarding its retries. */
  nat_ha_flush (0);
  if (td->state_sync_buffer)
    return VNET_API_ERROR_UNSPECIFIED;
  vec_foreach (entry, td->resend_queue)
    vec_free (entry->data);
  vec_reset_length (td->resend_queue);
  ha->tx_epoch = ha->next_tx_epoch;
  ha->rx_epoch = 0;
  ha->rx_ready = 0;
  ha->sequence_number = 0;
  ha->tx_failed = 0;
  ha->resync_ack_missed = 0;
  ha->resync_ack_count = 0;
  ha->in_resync = 1;
  ha->event_callback = event_callback;
  ha->client_index = client_index;
  ha->pid = pid;

  pool_foreach (session, nm->per_thread_data[0].sessions)
    {
      f64 age = now - session->last_heard;
      if (age >= nat_session_get_timeout (&nm->timeouts, session->nat_proto,
                                         session->state))
        continue;
      nat_ha_event_t event = {
        .event_type = NAT_HA_SNAPSHOT_ADD,
        .protocol = session->nat_proto,
        .flags = clib_host_to_net_u16 (session->flags),
        .in_addr = session->in2out.addr.as_u32,
        .out_addr = session->out2in.addr.as_u32,
        .in_port = session->in2out.port,
        .out_port = session->out2in.port,
        .eh_addr = session->ext_host_addr.as_u32,
        .eh_port = session->ext_host_port,
        .ehn_addr = session->ext_host_nat_addr.as_u32,
        .ehn_port = session->ext_host_nat_port,
        .total_pkts = clib_host_to_net_u32 ((u32) (clib_max (0., age) * 1000.)),
      };
      nat_ha_event_add (&event, 0, 0, 1);
      if (ha->tx_failed)
        break;
    }

  nat_ha_event_t end = { .event_type = NAT_HA_SNAPSHOT_END };
  nat_ha_event_add (&end, 0, 0, 1);
  nat_ha_flush (1);
  nat_ha_resync_fin ();
  return ha->tx_failed ? VNET_API_ERROR_UNSPECIFIED : 0;
}

static clib_error_t *
nat_ha_stream_command (vlib_main_t *vm, unformat_input_t *input,
                       vlib_cli_command_t *command)
{
  nat44_ei_main_t *nm = &nat44_ei_main;
  nat_ha_main_t *ha = &nat_ha_main;
  ip4_address_t peer;
  u32 epoch, port;

  if (unformat (input, "expect %U:%u generation %u", unformat_ip4_address,
                &peer, &port, &epoch))
    {
      if (!nat_ha_single_fib (nm) || !ha->src_port || ha->dst_port ||
          !epoch || !port || port > 65535 || ha->rx_epoch ||
          pool_elts (nm->per_thread_data[0].sessions))
        return clib_error_return (0, "expect requires an empty, fresh standby with a listener");
      ha->rx_epoch = epoch;
      ha->rx_peer = peer;
      ha->rx_peer_port = port;
      return 0;
    }
  if (unformat (input, "seed generation %u", &epoch))
    {
      ha->next_tx_epoch = epoch;
      int rv = nat_ha_resync (0, 0, 0);
      if (rv)
        return clib_error_return (0, "resync refused: %d", rv);
      return 0;
    }
  if (unformat (input, "status"))
    {
      f64 age = ha->rx_last_apply ? vlib_time_now (vm) - ha->rx_last_apply : -1;
      vlib_cli_output (vm,
        "tx_generation %u tx_failed %u tx_in_sync %u tx_pending %u tx_missed %u "
        "rx_generation %u rx_ready %u rx_failed %u rx_next %u rx_age %.3f",
        ha->tx_epoch, ha->tx_failed, ha->in_resync,
        (u32) vec_len (ha->per_thread_data[0].resend_queue), ha->resync_ack_missed,
        ha->rx_epoch, ha->rx_ready, ha->rx_failed, ha->rx_next, age);
      return 0;
    }
  return clib_error_return (0, "expected expect, seed or status");
}

VLIB_CLI_COMMAND (nat_ha_stream_cli, static) = {
  .path = "nat44 ei ha stream",
  .short_help = "nat44 ei ha stream <status | seed generation N | expect IP:PORT generation N>",
  .function = nat_ha_stream_command,
};

VLIB_REGISTER_NODE (nat_ha_handoff_node) = {
  .function = nat_ha_handoff_node_fn,
  .name = "nat44-ei-ha-handoff",
  .vector_size = sizeof (u32),
  .format_trace = format_nat_ha_handoff_trace,
  .type = VLIB_NODE_TYPE_INTERNAL,
  .n_errors = ARRAY_LEN(nat_ha_handoff_error_strings),
  .error_strings = nat_ha_handoff_error_strings,
  .n_next_nodes = 1,
  .next_nodes = {
    [0] = "error-drop",
  },
};
