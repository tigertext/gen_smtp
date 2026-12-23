%% RCPT needs an accepted MAIL first (CP-1092). Without one it used to get 250 and stay in the
%% envelope, so the next mail of the session was also delivered to that recipient.
%%
%% This module is also the callback module under test: it reports the calls to
%% handle_RCPT/2, handle_DATA/4 and handle_error/3 to the registered test process, refuses MAIL
%% from refused@example.com, and delegates the rest to smtp_server_example.
-module(rcpt_needs_mail_tests).

-include_lib("eunit/include/eunit.hrl").

-export([init/4, handle_HELO/2, handle_EHLO/3, handle_MAIL/2, handle_MAIL_extension/2,
	handle_RCPT/2, handle_RCPT_extension/2, handle_DATA/4, handle_RSET/1, handle_VRFY/2,
	handle_other/3, handle_STARTTLS/1, handle_error/3, code_change/3, terminate/2]).

-define(SERVER, rcpt_needs_mail_test_server).
-define(TEST_PROC, rcpt_needs_mail_test_proc).

init(Hostname, SessionCount, Address, Options) ->
	smtp_server_example:init(Hostname, SessionCount, Address, Options).
handle_HELO(Hostname, State) -> smtp_server_example:handle_HELO(Hostname, State).
handle_EHLO(Hostname, Extensions, State) ->
	smtp_server_example:handle_EHLO(Hostname, Extensions, State).
handle_MAIL(<<"refused@example.com">>, State) -> {error, "550 refused", State};
handle_MAIL(From, State) -> smtp_server_example:handle_MAIL(From, State).
handle_MAIL_extension(Ext, State) -> smtp_server_example:handle_MAIL_extension(Ext, State).
handle_RCPT(To, State) ->
	catch ?TEST_PROC ! {handle_rcpt, To},
	smtp_server_example:handle_RCPT(To, State).
handle_RCPT_extension(Ext, State) -> smtp_server_example:handle_RCPT_extension(Ext, State).
handle_DATA(From, To, _Data, State) ->
	catch ?TEST_PROC ! {handle_data, From, To},
	{ok, "queued", State}.
handle_RSET(State) -> smtp_server_example:handle_RSET(State).
handle_VRFY(Address, State) -> smtp_server_example:handle_VRFY(Address, State).
handle_other(Verb, Args, State) -> smtp_server_example:handle_other(Verb, Args, State).
handle_STARTTLS(State) -> smtp_server_example:handle_STARTTLS(State).
handle_error(Kind, Details, State) ->
	catch ?TEST_PROC ! {handle_error, Kind, Details},
	{ok, State}.
code_change(OldVsn, State, Extra) -> smtp_server_example:code_change(OldVsn, State, Extra).
terminate(Reason, State) -> smtp_server_example:terminate(Reason, State).

rcpt_needs_mail_test_() ->
	{setup, fun start_server/0, fun stop_server/1,
	 [{Title, {timeout, 20, fun() -> assert_not_in_next_mail(Before) end}} || {Title, Before} <- [
		{"no MAIL at all", []},
		{"MAIL with a bad address", [{"MAIL FROM:<a@example.com", "501"}]},
		{"MAIL with a bad syntax", [{"MAIL a@example.com", "501"}]},
		{"MAIL over the size limit", [{"MAIL FROM:<a@example.com> SIZE=99999999999", "552"}]},
		{"MAIL with an unsupported option", [{"MAIL FROM:<a@example.com> NOPE", "555"}]},
		{"MAIL refused by the callback module", [{"MAIL FROM:<refused@example.com>", "550"}]},
		{"after RSET", [{"MAIL FROM:<a@example.com>", "250"}, {"RSET", "250"}]},
		{"after a finished mail", [{"MAIL FROM:<a@example.com>", "250"}, {"RCPT TO:<first@example.com>", "250"},
			{"DATA", "354"}, {"Subject: one\r\n\r\nbody\r\n.", "250"}]}]]
	 ++ [{"usual order, several recipients and mails", {timeout, 20, fun usual_order/0}},
		 {"null sender", {timeout, 20, fun null_sender/0}}]}.

%% After Before, a RCPT gets 503, the callback module is told only through handle_error/3, and
%% the next mail goes only to its own recipient.
assert_not_in_next_mail(Before) ->
	in_session(fun(Sock) ->
		[expect(Sock, Line, Code) || {Line, Code} <- Before],
		flush(),
		?assertEqual("503 Error: need MAIL command\r\n", command(Sock, "RCPT TO:<stray@example.com>")),
		mail(Sock, "<b@example.com>", ["right@example.com"]),
		?assertEqual([{handle_error, out_of_order, <<"RCPT">>},
					  {handle_rcpt, <<"right@example.com">>},
					  {handle_data, <<"b@example.com">>, [<<"right@example.com">>]}], flush())
	end).

usual_order() ->
	in_session(fun(Sock) ->
		mail(Sock, "<a@example.com>", ["one@example.com", "two@example.com"]),
		mail(Sock, "<b@example.com>", ["three@example.com"]),
		?assertEqual([{handle_data, <<"a@example.com">>, [<<"one@example.com">>, <<"two@example.com">>]},
					  {handle_data, <<"b@example.com">>, [<<"three@example.com">>]}],
					 [M || M <- flush(), element(1, M) =:= handle_data])
	end).

%% MAIL FROM:<> is an accepted MAIL: a bounce still gets through.
null_sender() ->
	in_session(fun(Sock) ->
		mail(Sock, "<>", ["one@example.com"]),
		?assertEqual([{handle_data, <<>>, [<<"one@example.com">>]}],
					 [M || M <- flush(), element(1, M) =:= handle_data])
	end).

mail(Sock, From, Tos) ->
	expect(Sock, "MAIL FROM:" ++ From, "250"),
	[expect(Sock, "RCPT TO:<" ++ To ++ ">", "250") || To <- Tos],
	expect(Sock, "DATA", "354"),
	expect(Sock, "Subject: x\r\n\r\nbody\r\n.", "250").

in_session(Fun) ->
	register(?TEST_PROC, self()),
	{ok, Sock} = smtp_socket:connect(tcp, "localhost", ranch:get_port({local, ?SERVER})),
	try
		{ok, "220 " ++ _} = recv_line(Sock),
		"250" ++ _ = command(Sock, "HELO somehost.com"),
		Fun(Sock)
	after
		smtp_socket:close(Sock),
		unregister(?TEST_PROC)
	end.

expect(Sock, Line, Code) -> ?assertEqual({Line, Code}, {Line, lists:sublist(command(Sock, Line), 3)}).

command(Sock, Line) ->
	ok = smtp_socket:send(Sock, Line ++ "\r\n"),
	{ok, Reply} = recv_line(Sock),
	Reply.

recv_line(Sock) -> smtp_socket:recv(Sock, 0, 5000).

%% handle_RCPT and handle_DATA run before their reply. handle_error runs after it, but before
%% the session reads the next command, so it has arrived by the end of the next mail.
flush() ->
	receive M -> [M | flush()]
	after 0 -> []
	end.

start_server() ->
	gen_smtp_application:ensure_all_started(gen_smtp),
	{ok, Pid} = gen_smtp_server:start({local, ?SERVER}, ?MODULE, [{domain, "localhost"}, {port, 0}]),
	Pid.

stop_server(_Pid) ->
	gen_smtp_server:stop(?SERVER).
