# Runs in bare mode (-b) and loads the connection log only. The PostgreSQL, HTTP
# and file analyzers stay off because their logs would contain queries or content.
@load base/protocols/conn

redef LogAscii::use_json = T;
redef LogAscii::json_timestamps = JSON::TS_ISO8601;

# conn.log is written only when a connection ends. conn_delta.log reports the bytes
# moved since the previous report, every 5 seconds while a connection is open and once
# at the end, so a long-lived connection cannot hide a leak. Sizes only, no content.
module ConnDelta;

export {
	redef enum Log::ID += { LOG };
	const report_interval = 5sec &redef;

	type Info: record {
		ts: time &log;
		uid: string &log;
		seq: count &log;
		id: conn_id &log;
		proto: transport_proto &log;
		orig_bytes: count &log;
		resp_bytes: count &log;
		final: bool &log;
	};
}

redef record connection += {
	delta_orig: count &default=0;
	delta_resp: count &default=0;
	delta_seq: count &default=0;
};

function report(c: connection, final: bool)
	{
	local o = c$orig$size > c$delta_orig ? c$orig$size - c$delta_orig : 0;
	local r = c$resp$size > c$delta_resp ? c$resp$size - c$delta_resp : 0;
	if ( ! final && o == 0 && r == 0 )
		return;

	Log::write(ConnDelta::LOG, Info($ts=network_time(), $uid=c$uid, $seq=c$delta_seq,
	    $id=c$id, $proto=get_port_transport_proto(c$id$resp_p),
	    $orig_bytes=o, $resp_bytes=r, $final=final));
	c$delta_orig += o;
	c$delta_resp += r;
	++c$delta_seq;
	}

function poll(c: connection, cnt: count): interval
	{
	report(c, F);
	return report_interval;
	}

event zeek_init()
	{
	Log::create_stream(ConnDelta::LOG, [$columns=Info, $path="conn_delta"]);
	}

event new_connection(c: connection)
	{
	ConnPolling::watch(c, poll, 0, report_interval);
	}

event connection_state_remove(c: connection)
	{
	report(c, T);
	}
