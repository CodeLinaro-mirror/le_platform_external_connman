/*
 * Copyright (c) 2017, The Linux Foundation. All rights reserved.

 * Copyright (C) 2007-2010  Intel Corporation. All rights reserved.
 * Copyright (C) 2012  Intel Corporation. All rights reserved.

 * This program is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License version 2 as
 * published by the Free Software Foundation.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program; if not, write to the Free Software
 * Foundation, Inc., 51 Franklin St, Fifth Floor, Boston, MA  02110-1301  USA
 */

#ifdef HAVE_CONFIG_H
#include <config.h>
#endif

#include <string.h>
#include <errno.h>
#include <unistd.h>
#include <sys/types.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <sys/socket.h>
#include <netdb.h>

#include <stdio.h>
#include <net/if.h>

#include <dbus/dbus.h>
#include <glib.h>

/*
 * #error "Please define CONNMAN_API_SUBJECT_TO_CHANGE to acknowledge your
 * understanding that ConnMan hasn't reached a stable API."
 */
#define CONNMAN_API_SUBJECT_TO_CHANGE
#include <connman/plugin.h>
#include <connman/provider.h>
#include <connman/log.h>
#include <connman/task.h>
#include <connman/dbus.h>
#include <connman/inet.h>
#include <connman/agent.h>
#include <connman/setting.h>
#include <connman/vpn-dbus.h>

#include <sys/signalfd.h>
#include <vpn/vpn-provider.h>
#include <vpn/vpn-agent.h>

#include <vpn/plugins/vpn.h>
#include "libvici.h"
#include "ipsec_api.h"
#include "getaddr.h"
#include "vti_setup.h"
#define ARRAY_SIZE(a) (sizeof(a)/sizeof(a[0]))


static DBusConnection *connection;
static GMainLoop *main_loop = NULL;
static unsigned int __terminated = 0;
static GThread *listen_thread;


#define CONN_COUNT 5
#define ERR_INVALID -1


enum command_format_options_t {
	COMMAND_FORMAT_NONE   = 0,
	COMMAND_FORMAT_RAW    = (1<<0),
	COMMAND_FORMAT_PRETTY = (1<<1),
	COMMAND_FORMAT_PEM    = (1<<2),
};

typedef enum command_format_options_t command_format_options_t;

#define IPSEC_INIT_STATE	     0
#define IPSEC_IKE_READY_STATE	   (1<<0)
#define IPSEC_CHILD_READY_STATE    (1<<1)
#define IPSEC_VTI_READY_STATE	   (1<<2)
#define IPSEC_SUCCESS_STATE	   (1<<0)|(1<<1)|(1<<2)

struct ipsec_conn {
	char* vpn_name;		//e.g. NAD wifi ethernet
	char* conn_name;	//e.g. home_v4
	int state;
	struct vpn_provider *provider;
	struct ipsecvici_private_data private_data;
} conns[CONN_COUNT];

typedef struct ipsec_conn ipsec_conn_t;

enum vpn_index_t {
	INDEX_NAD0	= 0,
	INDEX_NAD1	= 1,
	INDEX_NAD2	= 2,
	INDEX_ETH	= 3,
	INDEX_WIFI	= 4,
};

typedef enum vpn_index_t vpn_index_t;

/*
 * if contains  NAD0 return	0
 * 		NAD1		1
 *		NAD2		2
 *		ethernet	3
 *		wifi		4
 */
static vpn_index_t get_vpn_name_type(const char* name)
{
	if (name == NULL) return -1;

	int len = strlen(name);
	int nad_l = strlen("NAD");
	int eth_l = strlen("ethernet");
	int wifi_l = strlen("wifi");
	int i;

	for (i = 0; i < len - nad_l; i++) {
		if (strncmp("NAD", name + i, nad_l) == 0) {
			if (*(name + i + nad_l) == (char)('0' + INDEX_NAD0))
				return INDEX_NAD0;
			if (*(name + i + nad_l) == (char)('0' + INDEX_NAD1))
				return INDEX_NAD1;
			if (*(name + i + nad_l) == (char)('0' + INDEX_NAD2))
				return INDEX_NAD2;
		}
	}

	for (i = 0; i <= len - eth_l; i++) {
		if (strncmp("ethernet", name + i, eth_l) == 0) return INDEX_ETH;
	}

	for (i = 0; i <= len - wifi_l; i++) {
		if (strncmp("wifi", name + i, wifi_l) == 0) return INDEX_WIFI;
	}

	return ERR_INVALID;
}

//Patch to parse local vip list
static int ipsecvici_local_ip_list_cb(void* data, vici_res_t* res, char* name, void* value, int len )
{
	if (data == NULL || name == NULL) return ERR_INVALID;

	int* index = (int*) data;
	DBG("local list is %s value is %s, index is %d\r\n", name, value, *index);

	if (*index > CONN_COUNT ||*index  < 0) {
		connman_error("index [%d] is wrong \r\n", *index);
		return ERR_INVALID;
	}
	if(0 == g_strcmp0("local-vips",name))
		conns[*index].private_data.local_vips = g_strndup((char *)value,len);
	DBG("value is %s\r\n", value);
	return 0;
}

//For IKE updown event
static int ipsecvici_ike_kv_cb(void* data, vici_res_t* res, char* name, void* value, int len )
{
	if (data == NULL || name == NULL) return ERR_INVALID;

	int* index = (int*) data;
	DBG("ike name is %s value is %.*s, index is %d\r\n",name, len, value, *index);

	if (*index > CONN_COUNT ||*index  < 0) {
		connman_error("index [%d] is wrong \r\n", *index);
		return ERR_INVALID;
	}

	if (0 == g_strcmp0("state", name)) {
		if (g_str_match_string("ESTABLISHED", (char *)value, 0)) {
			DBG("ike up %s success \r\n", (char* )value);
			conns[*index].state |= IPSEC_IKE_READY_STATE;
		}
		else {
			DBG("msg value %s\r\n", (char* )value);
		}
		return 0;
	}
	if(0 == g_strcmp0("local-host",name))
	{
		conns[*index].private_data.local_host = g_strndup((char *)value,len);
	}
	else if(0 == g_strcmp0("remote-host",name))
	{
		conns[*index].private_data.remote_host = g_strndup((char *)value,len);
	}
	return 0;
}

//CHILD updown event
static int ipsecvici_child_kv_cb(void* data, vici_res_t* res, char* name, void* value, int len )
{
	if (data == NULL || name == NULL) return ERR_INVALID;

	int* index = (int*) data;
	DBG("child name is %s value is %s, index is %d\r\n", name, value, *index);

	if (*index > CONN_COUNT ||*index  < 0) {
		connman_error("index [%d] is wrong \r\n", *index);
		return ERR_INVALID;
	}

	if (0 == g_strcmp0("state", name)) {
		if (g_str_match_string("ESTABLISHED", (char *)value, 0)) {
			DBG("child up % success s\r\n", (char* )value);
			conns[*index].state |= IPSEC_CHILD_READY_STATE;
		}
		else {
			DBG("msg value %s\r\n", (char* )value);
		}
		return 0;
	}

	if (0 == g_strcmp0("mark-in",name)) {
		DBG(" FOUND MARK INs\n");
		conns[*index].private_data.mark_in = g_strndup((char *)value,len);
	}

	return 0;
}

//CHILD SAS callback
static int ipsecvici_child_section_cb(void* data, vici_res_t* res, char* name)
{

	if (data == NULL || name == NULL) return ERR_INVALID;

	int* index = (int*) data;
	DBG("child-sas name is %s \r\n", name);

	if (*index > CONN_COUNT ||*index  < 0) {
		connman_error("index [%d] is wrong \r\n", *index);
		return ERR_INVALID;
	}

	if  (0 == g_strcmp0("child-sas",name)) {
		DBG("FOUND CHILD SAs\n");
		vici_parse_cb(res, ipsecvici_child_section_cb, NULL, NULL, index);
	}

	if  (0 == g_strcmp0(conns[*index].conn_name, name)) {
		vici_parse_cb(res, NULL, ipsecvici_child_kv_cb, NULL, index);
	}

	return 0;
}

static int ipsecvici_conn_cb(void *user, vici_res_t *res, char *name)
{
	/*
	 * this connection is something like home_v4 ...
	 * by this name, we can find conns index.
	 */
	if (user == NULL || name == NULL) return ERR_INVALID;

	DBG("conn name is %s", name);
	int index = 0;
	for (index = 0; index < ARRAY_SIZE(conns); index++) {
		if (0 == g_strcmp0(conns[index].conn_name, name))
			break;
	}

	if (ARRAY_SIZE(conns) == index) {
		DBG("conn name not found\r\n");
		return ERR_INVALID;
	}

	DBG("conn name is %s, event is %s\r\n",name ,user);
	if  (0 == g_strcmp0(user, "ike-updown"))
		vici_parse_cb(res, NULL, ipsecvici_ike_kv_cb, NULL, &index);
	if  (0 == g_strcmp0(user, "child-updown"))
		vici_parse_cb(res, ipsecvici_child_section_cb, ipsecvici_child_kv_cb, ipsecvici_local_ip_list_cb, &index);
	return 0;
}

static void list_cb(command_format_options_t *format, char *name, vici_res_t *res)
{
	char buf[256];
	int state, err = 0, index = 0;
	struct addrinfo tips, *pres;
	struct connman_ipaddress *ipaddr = NULL;
	char* server;

	DBG("event name: %s happens\n", name);

	vici_parse_cb(res, ipsecvici_conn_cb, NULL, NULL, name);
	/*
	 * if both ike and child are ready try vti here.
	 */

	for (index = 0; index < CONN_COUNT; index++) {
		DBG( "ipsecvici conns index: %d state: %d\n", index, conns[index].state);
		if (conns[index].state == (IPSEC_IKE_READY_STATE | IPSEC_CHILD_READY_STATE)) {
			/* vti setup */
			vti_setup(&conns[index].private_data); //vti setup here
			conns[index].state |= IPSEC_VTI_READY_STATE;
			/*
			 * Only if ike/child/vti all ready, ipsec is ready.
			 */
			if (conns[index].state == IPSEC_SUCCESS_STATE) {
				/*
				 * The setting of provider ipaddr does not make much sense
				 * for ipsec tunnels because we do not have any tunnel device
				 * but this needs to be done because of the way provider works
				 * (so that ipconfig struct is created in provider).
				 */
				vpn_set_ifname(conns[index].provider,
						conns[index].private_data.vpn_name);
				server = vpn_provider_get_string(conns[index].provider, "Host");
				if (!server) {
					vpn_provider_set_state(conns[index].provider,
							VPN_PROVIDER_STATE_FAILURE);
					goto out;
				}
				memset(&tips, 0, sizeof(tips));
				tips.ai_family = AF_UNSPEC;
				tips.ai_flags = AI_NUMERICHOST;

				err = getaddrinfo(server, NULL, &tips, &pres);
				if (err) {
					vpn_provider_set_state(conns[index].provider,
							VPN_PROVIDER_STATE_FAILURE);
					goto out;
				}

				ipaddr = connman_ipaddress_alloc(pres->ai_family);
				DBG("Local up addr %s\n",server);
				switch (pres->ai_family) {
					case AF_INET:
						connman_ipaddress_set_ipv4(ipaddr, conns[index].private_data.local_vips, NULL, server);
						break;
					case AF_INET6:
						connman_ipaddress_set_ipv6(ipaddr, server, 128, server);
						break;
					default:
						DBG("not supported network family %d",
								pres->ai_family);
						freeaddrinfo(pres);
						vpn_provider_set_state(conns[index].provider,
								VPN_PROVIDER_STATE_FAILURE);
						goto out;
				}

				vpn_provider_set_ipaddress(conns[index].provider, ipaddr);
				freeaddrinfo(pres);

				/*
				 * Set the provider state properly, otherwise service will disconnect
				 * it after 2 minutes (CONNECT_TIMEOUT in service.c)
				 */
				vpn_provider_set_state(conns[index].provider, VPN_PROVIDER_STATE_READY);
				/* vpn_notify_from_plugins(conns[index].provider, &state); */
			}
		}
	}
out:
	return;
}

/*
 *  A thread to listen notification coming from strongswan
 */
static int listen_event()
{
	int ret = 0;
	command_format_options_t format = COMMAND_FORMAT_NONE;
	vici_conn_t *conn;
	guint signal;
	int i,retries = 30;

	DBG("ipsecvivi listening daemon enter.ver3\n");

	format |= COMMAND_FORMAT_PRETTY;
	format |= COMMAND_FORMAT_RAW;

	vici_init();

	/*
	 *  charon default socket may not ready by now
	 */
	for (i = 0; i < retries; i++) {
		DBG("ipsecvivi before connect .\r\n");
		conn = vici_connect(NULL);
		DBG("ipsecvivi after connect .\r\n");
		if (conn)
			break;
		else
			usleep(300*1000);
	}

	if (i == retries) {
		ret = errno;
		DBG("ipsecvici connecting to default URI failed %s",strerror(errno));
		goto out;
	}

	main_loop = g_main_loop_new(NULL, FALSE);
	if (vici_register(conn, "ike-updown", list_cb, &format) != 0) {
		fprintf(stderr, "ipsecvici registering for IKE_SAs failed: %s\n",
				strerror(errno));
		return errno;
	}
	if (vici_register(conn, "child-updown", list_cb, &format) != 0) {
		fprintf(stderr, "ipsecvici registering for CHILD_SAs failed: %s\n",
				strerror(errno));
		return errno;
	}

	DBG("ipsecvivi enter main loop run.\r\n");
	g_main_loop_run(main_loop);

	vici_disconnect(conn);
out:
	DBG("ipsecvici listening daemon exit.\r\n");
	return ret;
}

static int ipsecvici_notify(DBusMessage *msg, struct vpn_provider *provider)
{
	/*
	 *  legacy API, just to compatible with vpn structure
	 */
	DBG("warning: ipsecvici_notify is called \r\n");
	return VPN_STATE_CONNECT;
}

static int ipsecvici_connect(struct vpn_provider *provider,
			struct connman_task *task, const char *if_name,
			vpn_provider_connect_cb_t cb, const char *dbus_sender,
			void *user_data)
{

	/*
	 * get vpn name and conf file
	 * config file should be located in /etc/swanctl/swanctl.conf+conf_name
	 */
	char* conf_name = NULL;
	char* vpn_name = NULL;
	const char* prov_name = vpn_provider_get_string(provider, "Name");
	int ret = -1;
	vici_conn_t* conn;
	int idx = get_vpn_name_type(prov_name);
	if (idx == ERR_INVALID) {
		DBG("ipsecvici wrong vpn name: %s\n", prov_name);
                vpn_provider_set_state(conns[idx].provider,VPN_PROVIDER_STATE_FAILURE);
                conns[idx].state = IPSEC_INIT_STATE;
                ret = -1;
		goto rcleannone;
	}
	vpn_name = conns[idx].vpn_name;
	conf_name = vpn_name;
	DBG("ipsecvici get vpn name %s\n", vpn_name);

	conns[idx].provider = provider;
	// get current IP addr
	char* ipaddr = find_ipaddress_by_service_keyname(vpn_name,
			                 conns[idx].provider);

	if (ipaddr == NULL) {
		fprintf(stderr, "ipsecvici can't get ip address\n");
                vpn_provider_set_state(conns[idx].provider,VPN_PROVIDER_STATE_FAILURE);
                conns[idx].state = IPSEC_INIT_STATE;
                ret = -1;
		goto rcleannone;
	}
	DBG("ipsecvici get ip addr %s\n", ipaddr);

	/*
	 * create a conn object for further vici operations
	 * for win32, vici_connect default link to URI "tcp://127.0.0.1:6543"
	 * otherwise, link to URI "unix:///tmp/strongswan-vici-request-test"
	 */
	conn = vici_connect(NULL);
	if (conn == NULL) {
		fprintf(stderr, "ipsecvici vici_connect failed\n");
                vpn_provider_set_state(conns[idx].provider,VPN_PROVIDER_STATE_FAILURE);
                conns[idx].state = IPSEC_INIT_STATE;
                ret = -1;
		goto rcleanip;
	}

	/*
	 * load ipsec configuration
	 * input is ipaddr and conf_name
	 * besides conn name(e.g. home_v4) will be assigned into conns[idx]
	 * during parsing
	 * same to swanctl --load-conns + swanctl --load-creds
	 * get mark in from event message not from config file
	 * still keep the mark_in-config-file-reading function but no more buffer copy
	 */
	char* tmp_conn_name = NULL;
	char* tmp_mark_in = NULL;
	load_conns(conn, conf_name, ipaddr, &tmp_conn_name, &tmp_mark_in);
	load_creds(conn, conf_name);
	conns[idx].provider = provider;
	conns[idx].conn_name = g_strndup(tmp_conn_name, strlen(tmp_conn_name));
	DBG("ipsecvici get conn_name %s mark_in %s idx %d\n", conns[idx].conn_name,
			conns[idx].private_data.mark_in, idx);

	/*
	 * start connecting by initiate the corresponding conn name
	 * same to swanctl --initiate --child conn_name
	 */
	ret = initiate(conn, conns[idx].conn_name);
	if (!!ret) {
		fprintf(stderr, "ipsecvici initiate failed\n");
                g_free(conns[idx].conn_name);
                vpn_provider_set_state(conns[idx].provider,VPN_PROVIDER_STATE_FAILURE);
                conns[idx].state = IPSEC_INIT_STATE;
                ret = -1;
	}
	vici_disconnect(conn);
rcleanip:
	free(ipaddr);
rcleannone:

	return ret;
}

static int ipsecvici_error_code(struct vpn_provider *provider, int exit_code)
{
	switch (exit_code) {
	case 1:
		return CONNMAN_PROVIDER_ERROR_CONNECT_FAILED;
	default:
		return CONNMAN_PROVIDER_ERROR_UNKNOWN;
	}
}

static void ipsecvici_disconnect(struct vpn_provider *provider)
{
	DBG("ipsecvici disconnect!\n");

	// find the corresponding conn
	vici_conn_t* conn;
	int res;
	const char* prov_name = vpn_provider_get_string(provider, "Name");
	int idx = get_vpn_name_type(prov_name);
	if (idx == -1) {
		fprintf(stderr, "wrong vpn name: %s\n", prov_name);
		return;
	}

	// create a conn object for further vici operations
	conn = vici_connect(NULL);
	if (conn == NULL) {
		fprintf(stderr, "ipsecvici vici_connect failed\n");
		return;
	}

	// terminate connection based on its conn name
	// same to swanctl --terminate --ike conn_name
	vti_cleanup(&conns[idx].private_data);
	res = terminate(conn, conns[idx].conn_name);
	DBG("disconnect terminate prov name is %s, idx is %d, conn_name is %s\r\n",
					prov_name, idx, conns[idx].conn_name);
	g_free(conns[idx].private_data.local_host);
	g_free(conns[idx].private_data.remote_host);
	g_free(conns[idx].private_data.local_vips);
	g_free(conns[idx].private_data.mark_in);
	g_free(conns[idx].conn_name);
	if (res != 0) {
		fprintf(stderr, "ipsecvici terminate failed\n");
		DBG("terminate failed %s\r\n", strerror(res));
		vici_disconnect(conn);
		return;
	}

	vici_disconnect(conn);

	vpn_provider_set_state(conns[idx].provider, VPN_PROVIDER_STATE_DISCONNECT);
	conns[idx].state = 0;

	vpn_provider_set_string(provider, "ipsecvici.Password", NULL);
}

static int ipsecvici_save(struct vpn_provider *provider, GKeyFile *keyfile)
{
	return 0;
}

static struct vpn_driver vpn_driver = {
	.flags		= VPN_FLAG_NO_TUN,
	.notify		= ipsecvici_notify,
	.connect	= ipsecvici_connect,
	.error_code	= ipsecvici_error_code,
	.save		= ipsecvici_save,
	.disconnect	= ipsecvici_disconnect,
};

static int ipsecvici_init(void)
{
	int i;
	DBG("ipsecvici_init!\n");
	connection = connman_dbus_get_connection();

	conns[0].vpn_name = "NAD0";
	conns[1].vpn_name = "NAD1";
	conns[2].vpn_name = "NAD2";
	conns[3].vpn_name = "ethernet";
	conns[4].vpn_name = "wifi";
	conns[0].private_data.vpn_name = "vpn_NAD0";
	conns[1].private_data.vpn_name = "vpn_NAD1";
	conns[2].private_data.vpn_name = "vpn_NAD2";
	conns[3].private_data.vpn_name = "vpn_ethernet";
	conns[4].private_data.vpn_name = "vpn_wifi";
	for (i = 0; i < CONN_COUNT; i++) {
		conns[i].conn_name = NULL;
	}

	vici_init();
	/*
	 * create a thread for notification
	 */
	listen_thread = g_thread_new("listening_thread", listen_event, NULL);
	if (listen_thread == NULL) {
		DBG("ipsec failed to create listen thread\r\n");
	}
	DBG("ipsecvici_init finish!\n");

	return vpn_register("ipsecvici", &vpn_driver, "/usr/sbin/ipsec");
}

static void ipsecvici_exit(void)
{
	vpn_unregister("ipsecvici");
	if (listen_thread)
		g_thread_exit(listen_thread);
	vici_deinit();
	dbus_connection_unref(connection);
}

CONNMAN_PLUGIN_DEFINE(ipsecvici, "ipsecvici plugin", VERSION,
	 CONNMAN_PLUGIN_PRIORITY_DEFAULT, ipsecvici_init, ipsecvici_exit)
