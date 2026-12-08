/*
 * pgts_fuzz.c — libFuzzer harnesses for pg_textsearch, run inside a real, in-process PostgreSQL 17
 * backend (the stand-alone `postgres --single` startup sequence, PostgresSingleUserMain()), with
 * pg_textsearch loaded through genuine shared_preload_libraries processing (its _PG_init refuses
 * any other way). The extension itself is the sanitized, SanCov-instrumented pg_textsearch.so;
 * PostgreSQL is the uninstrumented host.
 *
 * One source, five targets (FUZZ_MODE, set by build.sh):
 *   MODE_SQL          input = SQL text, executed with SPI as the unprivileged role `fuzz`
 *   MODE_INDEX_QUERY  input = "query\n doc\n doc ..." -> CREATE INDEX USING bm25, INSERT, ORDER BY <@>
 *   MODE_VECTOR_IN    input = a bm25vector text literal -> in, out, send, recv
 *   MODE_VECTOR_RECV  input = bm25vector binary (COPY BINARY / bind) form -> recv, out, send, in
 *   MODE_QUERY_IO     input = byte0 selects text/binary bm25query, then out/send/recv/eq and scoring
 *   MODE_INDEX_LIFECYCLE input = byte-coded ops (insert/update/delete/spill/merge/compact/REINDEX/
 *                     GUC/query) on one table with a bm25 index
 *
 * Per-process state: LLVMFuzzerInitialize copies the template data directory that build.sh made
 * with initdb to a fresh directory under $TMPDIR, starts the backend there, runs CREATE EXTENSION
 * and creates role `fuzz` (and, for the type I/O modes, a small table with the bm25
 * index docs_idx that index-qualified literals name), and commits.
 * Every input then runs in ONE transaction that is always rolled back, so its catalog/heap/index
 * changes never reach the next input; session-level leftovers (prepared statements, advisory
 * locks, LISTEN) are dropped after each input. ERROR is PostgreSQL's normal way to reject bad
 * input: it is caught with PG_TRY/PG_CATCH — the server's own recovery mechanism, as in
 * PostgresMain() — and the transaction aborted. FATAL/PANIC and sanitizer reports are findings.
 */
#include "postgres.h"

#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#include "access/xact.h"
#include "access/xlog.h"
#include "catalog/namespace.h"
#include "catalog/pg_type.h"
#include "commands/async.h"
#include "commands/prepare.h"
#include "executor/spi.h"
#include "fmgr.h"
#include "lib/stringinfo.h"
#include "libpq/pqformat.h"
#include "libpq/pqsignal.h"
#include "utils/acl.h"
#include "miscadmin.h"
#include "parser/parse_type.h"
#include "pgstat.h"
#include "postmaster/postmaster.h"
#include "storage/ipc.h"
#include "storage/lock.h"
#include "storage/proc.h"
#include "tcop/tcopprot.h"
#include "utils/builtins.h"
#include "mb/pg_wchar.h"
#include "utils/guc.h"
#include "utils/lsyscache.h"
#include "utils/memutils.h"
#include "utils/snapmgr.h"
#include "utils/timeout.h"
#include "utils/timestamp.h"

#define MODE_SQL 1
#define MODE_INDEX_QUERY 2
#define MODE_VECTOR_IN 3
#define MODE_VECTOR_RECV 4
#define MODE_QUERY_IO 5
#define MODE_INDEX_LIFECYCLE 6

#ifndef FUZZ_MODE
#error "FUZZ_MODE must be defined"
#endif

int LLVMFuzzerInitialize(int *argc, char ***argv);
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);
extern int LLVMFuzzerRunDriver(int *argc, char ***argv, int (*cb)(const uint8_t *, size_t)) __attribute__((weak));

static char datadir[PATH_MAX];
static Oid vector_typ, query_typ, fuzz_role;
static bool report_errors = true; /* setup errors are fatal and reported */

static void
fuzz_die(const char *msg)
{
	fprintf(stderr, "pgts_fuzz: %s\n", msg);
	abort();
}

static void
remove_datadir(int code, Datum arg)
{
	(void) code;
	(void) arg;
	if (datadir[0] && getpid() == MyProcPid)
	{
		pid_t pid = fork();
		if (pid == 0)
		{
			execlp("rm", "rm", "-rf", datadir, (char *) NULL);
			_exit(127);
		}
		if (pid > 0)
			waitpid(pid, NULL, 0);
	}
}

static void
copy_template(const char *tmpl)
{
	char src[PATH_MAX + 4];
	pid_t pid;
	int st = 0;

	snprintf(src, sizeof(src), "%s/.", tmpl);
	pid = fork();
	if (pid == 0)
	{
		execlp("cp", "cp", "-R", src, datadir, (char *) NULL);
		_exit(127);
	}
	if (pid < 0 || waitpid(pid, &st, 0) < 0 || !WIFEXITED(st) || WEXITSTATUS(st) != 0)
		fuzz_die("copying the template data directory failed");
	if (chmod(datadir, 0700) != 0)
		fuzz_die("chmod datadir");
}

/* Run SQL in the current transaction; returns false if it raised an ERROR (state is then aborted). */
static bool
run_sql_args(const char *sql, int nargs, Oid *types, Datum *vals, const char *nulls)
{
	volatile bool ok = true;
	MemoryContext oldctx = CurrentMemoryContext;
	ResourceOwner oldowner = CurrentResourceOwner;

	BeginInternalSubTransaction(NULL);
	MemoryContextSwitchTo(oldctx);
	PG_TRY();
	{
		PushActiveSnapshot(GetTransactionSnapshot());
		if (SPI_connect() != SPI_OK_CONNECT)
			fuzz_die("SPI_connect");
		if (nargs > 0)
			SPI_execute_with_args(sql, nargs, types, vals, nulls, false, 0);
		else
			SPI_execute(sql, false, 0);
		SPI_finish();
		PopActiveSnapshot();
		ReleaseCurrentSubTransaction();
	}
	PG_CATCH();
	{
		ok = false;
		MemoryContextSwitchTo(oldctx);
		if (report_errors)
		{
			ErrorData *e = CopyErrorData();
			fprintf(stderr, "pgts_fuzz: ERROR: %s\n", e->message);
		}
		FlushErrorState();
		RollbackAndReleaseCurrentSubTransaction();
	}
	PG_END_TRY();
	MemoryContextSwitchTo(oldctx);
	CurrentResourceOwner = oldowner;
	return ok;
}

static bool
run_sql(const char *sql)
{
	return run_sql_args(sql, 0, NULL, NULL, NULL);
}

static void
setup_sql(const char *sql)
{
	if (!run_sql(sql))
		fuzz_die(sql);
}

/* The PostgresSingleUserMain() + PostgresMain() startup sequence, minus the query loop. */
static void
start_backend(const char *exe)
{
	char *pargv[] = {
		(char *) exe, "--single",
		"-c", "shared_preload_libraries=pg_textsearch",
		"-c", "fsync=off",
		"-c", "full_page_writes=off",
		"-c", "shared_buffers=16MB",
		"-c", "max_connections=5",
		"-c", "log_min_messages=fatal",
		"-c", "client_min_messages=error",
		"-c", "jit=off",
		"-c", "max_stack_depth=1MB",
		"postgres", NULL};
	int pargc = (int) (sizeof(pargv) / sizeof(pargv[0])) - 1;
	const char *dbname = NULL;

	progname = "postgres";
	MyProcPid = getpid();
	MemoryContextInit();
	InitStandaloneProcess(exe);
	InitializeGUCOptions();
	process_postgres_switches(pargc, pargv, PGC_POSTMASTER, &dbname);
	if (!SelectConfigFiles(datadir, progname))
		fuzz_die("SelectConfigFiles");
	checkDataDir();
	ChangeToDataDir();
	CreateDataDirLockFile(false);
	LocalProcessControlFile(false);
	process_shared_preload_libraries();
	InitializeMaxBackends();
	process_shmem_requests();
	InitializeShmemGUCs();
	InitializeWalConsistencyChecking();
	CreateSharedMemoryAndSemaphores();
	PgStartTime = GetCurrentTimestamp();
	InitProcess();

	SetProcessingMode(InitProcessing);
	/*
	 * As PostgresMain() does before BaseInit(): InitPostgres() registers the backend's timeout
	 * reasons, which a cassert build checks are initialized. Nothing here arms a timeout (no
	 * statement/lock/idle timeouts are set and a lone backend never waits on a lock); libFuzzer
	 * installs its own SIGALRM handler after LLVMFuzzerInitialize when it runs with -timeout.
	 */
	InitializeTimeouts();
	BaseInit();
	sigprocmask(SIG_SETMASK, &UnBlockSig, NULL);
	InitPostgres(dbname ? dbname : "postgres", InvalidOid, "postgres", InvalidOid, 0, NULL);
	SetProcessingMode(NormalProcessing);
	/*
	 * The inputs model a client session, so account the rest as a regular backend: PG 17's
	 * pgstat_tracks_io_object() says a B_STANDALONE_BACKEND never does temp-relation IO, and a
	 * cassert build asserts that on the first temp table (CREATE TEMP TABLE, serial sequences).
	 */
	MyBackendType = B_BACKEND;
	MessageContext = AllocSetContextCreate(TopMemoryContext, "MessageContext", ALLOCSET_DEFAULT_SIZES);
	whereToSendOutput = DestNone;
}

/*
 * The backend chdir()s into its data directory and addresses every relation file relative to it,
 * so it must stay there. libFuzzer parses its arguments after LLVMFuzzerInitialize returns: make
 * every relative path argument (corpus dirs, input files, path-valued flags) absolute against the
 * original working directory, and default -artifact_prefix to it, so crash files land where the
 * caller expects rather than in the scratch data directory.
 */
static void
absolutize_args(int *argc, char ***argv, const char *cwd)
{
	static const char *pathflags[] = {"-artifact_prefix=", "-exact_artifact_path=", "-dict=",
									  "-merge_control_file=", "-features_dir=", "-stop_file=",
									  "-mutation_graph_file=", "-seed_inputs=", NULL};
	int n = *argc, i, j;
	char **nv = calloc((size_t) n + 2, sizeof(char *));
	bool have_prefix = false;

	if (!nv)
		fuzz_die("calloc");
	for (i = 0; i < n; i++)
	{
		char *a = (*argv)[i];
		const char *val = a, *flag = "";
		size_t fl = 0;

		nv[i] = a;
		if (i == 0)
			continue;
		if (a[0] == '-')
		{
			for (j = 0; pathflags[j]; j++)
				if (strncmp(a, pathflags[j], strlen(pathflags[j])) == 0)
					break;
			if (!pathflags[j])
				continue;
			flag = pathflags[j];
			fl = strlen(flag);
			val = a + fl;
			if (j == 0)
				have_prefix = true;
		}
		if (val[0] != '/' && val[0] != '\0')
		{
			size_t len = fl + strlen(cwd) + 1 + strlen(val) + 1;
			nv[i] = malloc(len);
			if (!nv[i])
				fuzz_die("malloc");
			snprintf(nv[i], len, "%.*s%s/%s", (int) fl, flag, cwd, val);
		}
	}
	/* libFuzzer only: the -standalone reproducer driver treats every argument as an input file */
	if (!have_prefix && n > 0 && LLVMFuzzerRunDriver)
	{
		size_t len = strlen("-artifact_prefix=") + strlen(cwd) + 2;
		nv[n] = malloc(len);
		if (!nv[n])
			fuzz_die("malloc");
		snprintf(nv[n], len, "-artifact_prefix=%s/", cwd);
		n++;
	}
	nv[n] = NULL;
	*argc = n;
	*argv = nv;
}

int
LLVMFuzzerInitialize(int *argc, char ***argv)
{
	char exe[PATH_MAX], tmpl[PATH_MAX + 32], *slash;
	const char *tmp = getenv("TMPDIR");
	ssize_t n;

	char cwd[PATH_MAX];
	/*
	 * checkDataDir() sets the process umask to 077. libFuzzer writes its corpus and crash files
	 * from this same process, and Mayhem cannot read them back when they come out 0600 (its runs
	 * then fail with "An internal error occurred" before fuzzing starts). Restore the caller's
	 * umask once the backend is up; PostgreSQL passes explicit modes for its own files.
	 */
	mode_t saved_umask = umask(022);

	umask(saved_umask);
	if (!getcwd(cwd, sizeof(cwd)))
		fuzz_die("getcwd");
	if (argc && argv && *argv)
		absolutize_args(argc, argv, cwd);
	n = readlink("/proc/self/exe", exe, sizeof(exe) - 1);
	if (n <= 0)
		fuzz_die("readlink /proc/self/exe");
	exe[n] = '\0';
	/* binaries live in <prefix>/bin, the initdb template in <prefix>/template */
	strcpy(tmpl, exe);
	slash = strrchr(tmpl, '/');
	*slash = '\0';
	slash = strrchr(tmpl, '/');
	strcpy(slash, "/template");

	snprintf(datadir, sizeof(datadir), "%s/pgts-fuzz-XXXXXX", (tmp && *tmp) ? tmp : "/tmp");
	if (!mkdtemp(datadir))
		fuzz_die("mkdtemp");
	copy_template(tmpl);
	start_backend(exe);
	MyProcPid = getpid();
	/* after shmem_exit's shutdown checkpoint, which still writes into the data directory */
	on_proc_exit(remove_datadir, (Datum) 0);

	/* One-time setup, committed. */
	StartTransactionCommand();
	setup_sql("CREATE EXTENSION pg_textsearch");
	setup_sql("CREATE ROLE fuzz NOSUPERUSER NOCREATEDB NOCREATEROLE");
	setup_sql("GRANT CREATE, USAGE ON SCHEMA public TO fuzz");
#if FUZZ_MODE >= MODE_VECTOR_IN
	/* an index for the index-qualified "idx:{...}" literal forms to name */
	setup_sql("CREATE TABLE docs(id int, body text)");
	setup_sql("INSERT INTO docs VALUES (1,'the quick brown fox'),(2,'jumped over the lazy dog'),"
			  "(3,'postgres full text search with bm25 ranking'),(4,'fox and dog and fox')");
	setup_sql("CREATE INDEX docs_idx ON docs USING bm25(body) WITH (text_config='english')");
	setup_sql("GRANT SELECT ON docs TO fuzz");
#endif
	CommitTransactionCommand();

	/*
	 * Drop to the unprivileged role for the inputs: no COPY TO/FROM PROGRAM, no server file
	 * access, no C functions, no ALTER SYSTEM, and the bm25_test_* fault injectors and debug
	 * dumpers are REVOKEd from PUBLIC by the extension's own install script.
	 */
	StartTransactionCommand();
	fuzz_role = get_role_oid("fuzz", false);
	vector_typ = TypenameGetTypid("bm25vector");
	query_typ = TypenameGetTypid("bm25query");
	CommitTransactionCommand();
	/*
	 * A stand-alone backend is authenticated as the bootstrap superuser (InitPostgres ->
	 * InitializeSessionUserIdStandalone), so switch the session user, as SET SESSION AUTHORIZATION
	 * does. LLVMFuzzerTestOneInput then locks it per input (see there).
	 */
	SetSessionAuthorization(fuzz_role, false);
	if (!OidIsValid(vector_typ) || !OidIsValid(query_typ))
		fuzz_die("extension types not found");
	report_errors = getenv("PGTS_FUZZ_VERBOSE") != NULL;
	umask(saved_umask);
	return 0;
}

static void
end_input(void)
{
	AbortCurrentTransaction();
	DropAllPreparedStatements();
	LockReleaseAll(USER_LOCKMETHOD, true);
	MemoryContextReset(MessageContext);
}

#if FUZZ_MODE == MODE_VECTOR_IN || FUZZ_MODE == MODE_VECTOR_RECV || FUZZ_MODE == MODE_QUERY_IO
/* Type I/O round trip through the type's own in/out/send/recv functions (fmgr). */
static void
type_roundtrip(Oid typ, const char *text, const uint8_t *bin, size_t binlen)
{
	Oid infn, outfn, recvfn, sendfn, ioparam;
	bool isvarlena;
	MemoryContext oldctx = CurrentMemoryContext;

	getTypeInputInfo(typ, &infn, &ioparam);
	getTypeOutputInfo(typ, &outfn, &isvarlena);
	getTypeBinaryInputInfo(typ, &recvfn, &ioparam);
	getTypeBinaryOutputInfo(typ, &sendfn, &isvarlena);

	BeginInternalSubTransaction(NULL);
	MemoryContextSwitchTo(oldctx);
	PG_TRY();
	{
		Datum d;
		char *out;
		bytea *sent;
		StringInfoData buf;

		if (text)
			d = OidInputFunctionCall(infn, (char *) text, ioparam, -1);
		else
		{
			buf.data = palloc(binlen + 1);
			memcpy(buf.data, bin, binlen);
			buf.data[binlen] = '\0';
			buf.len = (int) binlen;
			buf.maxlen = (int) binlen + 1;
			buf.cursor = 0;
			d = OidReceiveFunctionCall(recvfn, &buf, ioparam, -1);
		}
		out = OidOutputFunctionCall(outfn, d);
		sent = OidSendFunctionCall(sendfn, d);
		/* re-read both encodings the type just produced */
		(void) OidInputFunctionCall(infn, out, ioparam, -1);
		buf.data = VARDATA(sent);
		buf.len = VARSIZE(sent) - VARHDRSZ;
		buf.maxlen = buf.len;
		buf.cursor = 0;
		(void) OidReceiveFunctionCall(recvfn, &buf, ioparam, -1);
		ReleaseCurrentSubTransaction();
	}
	PG_CATCH();
	{
		MemoryContextSwitchTo(oldctx);
		FlushErrorState();
		RollbackAndReleaseCurrentSubTransaction();
	}
	PG_END_TRY();
	MemoryContextSwitchTo(oldctx);
}
#endif

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	char *text;

	if (size > (1 << 20))
		return -1;
#if FUZZ_MODE != MODE_VECTOR_RECV && FUZZ_MODE != MODE_INDEX_LIFECYCLE
	{
		/*
		 * The text these modes hand the backend (up to the first NUL, where it is cut) is only valid
		 * input if it is valid in the server encoding: the server verifies every string a client
		 * sends (pg_client_to_server / pg_verifymbstr in the protocol layer, textin, the type input
		 * functions' callers) before any of it reaches the parser, to_tsvector or a type's input
		 * function. The binary branch of MODE_QUERY_IO goes through recv, which checks its own.
		 */
		const uint8_t *str = data;
		size_t len = size;
		const void *nul;

#if FUZZ_MODE == MODE_QUERY_IO
		if (size < 1 || !(data[0] & 1))
			len = 0;
		else
			str++, len--;
#endif
		nul = memchr(str, 0, len);
		if (nul)
			len = (size_t) ((const uint8_t *) nul - str);
		if (!pg_verifymbstr((const char *) str, (int) len, true))
			return -1;
	}
#endif
	StartTransactionCommand();
	/*
	 * Lock the role the way a SECURITY DEFINER call does: under SECURITY_LOCAL_USERID_CHANGE,
	 * SET/RESET ROLE and SET/RESET SESSION AUTHORIZATION (and DISCARD ALL) fail, so no input can
	 * get the bootstrap superuser back. A top-level transaction must start with no security
	 * context, so this is set per input; end_input()'s abort restores (fuzz, 0).
	 */
	SetUserIdAndSecContext(fuzz_role, SECURITY_LOCAL_USERID_CHANGE);
	MemoryContextSwitchTo(MessageContext);
	text = palloc(size + 1);
	memcpy(text, data, size);
	text[size] = '\0';

#if FUZZ_MODE == MODE_SQL
	/* SQL text cannot contain NUL; the server's protocol layer cuts the string there too. */
	run_sql(text);
#elif FUZZ_MODE == MODE_INDEX_QUERY
	{
		/* line 0: [config byte] query ; lines 1..: documents (the first half before CREATE INDEX) */
		static const char *configs[] = {"english", "simple", "german", "french"};
		char *lines[129];
		int nlines = 0, i;
		char *p = text, sql[256];
		Oid t1[] = {TEXTOID};
		Oid t2[] = {TEXTOID, TEXTOID};
		Datum v[2];
		const char *cfg;

		while (p && nlines < 129)
		{
			char *nl = strchr(p, '\n');
			if (nl)
				*nl = '\0';
			lines[nlines++] = p;
			p = nl ? nl + 1 : NULL;
		}
		cfg = configs[(unsigned char) lines[0][0] % 4];
		if (lines[0][0])
			lines[0]++;
		if (run_sql("CREATE TABLE t(id serial, body text)"))
		{
			int half = 1 + (nlines - 1) / 2;
			for (i = 1; i < half; i++)
			{
				v[0] = CStringGetTextDatum(lines[i]);
				run_sql_args("INSERT INTO t(body) VALUES ($1)", 1, t1, v, NULL);
			}
			snprintf(sql, sizeof(sql), "CREATE INDEX t_idx ON t USING bm25(body) WITH (text_config='%s')", cfg);
			if (run_sql(sql))
			{
				for (i = half; i < nlines; i++)
				{
					v[0] = CStringGetTextDatum(lines[i]);
					run_sql_args("INSERT INTO t(body) VALUES ($1)", 1, t1, v, NULL);
				}
				v[0] = CStringGetTextDatum(lines[0]);
				v[1] = CStringGetTextDatum("t_idx");
				run_sql_args("SELECT id, body <@> to_bm25query($1, $2) FROM t ORDER BY body <@> to_bm25query($1, $2) LIMIT 5",
							 2, t2, v, NULL);
				run_sql_args("SELECT count(*) FROM t WHERE body <@> to_bm25query($1, $2) < -0.0001",
							 2, t2, v, NULL);
				run_sql_args("SELECT id FROM t ORDER BY body <@> $1 LIMIT 3", 1, t1, v, NULL);
				run_sql_args("SELECT bm25_text_text_score(body, $1) FROM t", 1, t1, v, NULL);
				run_sql("DELETE FROM t WHERE id % 3 = 0");
				run_sql_args("SELECT id FROM t ORDER BY body <@> to_bm25query($1, $2) LIMIT 5", 2, t2, v, NULL);
			}
		}
	}
#elif FUZZ_MODE == MODE_VECTOR_IN
	type_roundtrip(vector_typ, text, NULL, 0);
#elif FUZZ_MODE == MODE_VECTOR_RECV
	type_roundtrip(vector_typ, NULL, data, size);
#elif FUZZ_MODE == MODE_QUERY_IO
	if (size >= 1)
	{
		if (data[0] & 1)
			type_roundtrip(query_typ, text + 1, NULL, 0);
		else
			type_roundtrip(query_typ, NULL, data + 1, size - 1);

		/* store the value in a table (short varlena header on read-back), then compare and score it */
		if ((data[0] & 1) && run_sql("CREATE TEMP TABLE q(v bm25query)"))
		{
			Oid t1[] = {TEXTOID};
			Datum v[1];

			v[0] = CStringGetTextDatum(text + 1);
			if (run_sql_args("INSERT INTO q VALUES ($1::bm25query)", 1, t1, v, NULL))
			{
				run_sql("SELECT v::text, v = v, bm25query_send(v), 'the lazy fox' <@> v FROM q");
				run_sql("SELECT id FROM docs ORDER BY body <@> (SELECT v FROM q LIMIT 1) LIMIT 3");
			}
		}
	}
#elif FUZZ_MODE == MODE_INDEX_LIFECYCLE
	{
		static const char *words[16] = {"fox", "dog", "quick", "lazy", "brown", "jumps", "over", "the",
										"search", "rank", "index", "segment", "merge", "posting", "bm25", "zebra"};
		static const char *gucs[] = {
			"SET LOCAL pg_textsearch.memtable_pages_threshold = 1",
			"SET LOCAL pg_textsearch.segments_per_level = 2",
			"SET LOCAL pg_textsearch.compress_segments = off",
			"SET LOCAL pg_textsearch.bulk_load_threshold = 1",
			"SET LOCAL pg_textsearch.memtable_cache_enabled = off",
			"SET LOCAL pg_textsearch.default_limit = 3",
			"SET LOCAL enable_seqscan = off",
			"SET LOCAL pg_textsearch.compress_segments = on"};
		static const char *cfgs[4] = {"english", "simple", "german", "french"};
		Oid t1[] = {TEXTOID};
		Datum v[1];
		char sql[256];
		size_t i = 1;

		if (size < 1)
			goto done;
		snprintf(sql, sizeof(sql),
				 "CREATE TABLE t(id serial, body text); CREATE INDEX t_idx ON t USING bm25(body) "
				 "WITH (text_config='%s', k1=%.1f, b=%.2f)",
				 cfgs[data[0] & 3], 0.5 + ((data[0] >> 2) & 3) * 0.5, ((data[0] >> 4) & 3) * 0.25);
		if (!run_sql(sql))
			goto done;
		while (i < size)
		{
			uint8_t op = data[i++];
			uint8_t arg = i < size ? data[i] : 0;

			switch (op % 10)
			{
				case 0:			/* INSERT a document of up to 8 words, then optionally repeat it */
				{
					StringInfoData doc;
					int n = 1 + (arg & 7), k;

					initStringInfo(&doc);
					i++;
					for (k = 0; k < n && i < size; k++, i++)
						appendStringInfo(&doc, "%s%s", k ? " " : "", words[data[i] & 15]);
					v[0] = CStringGetTextDatum(doc.data);
					snprintf(sql, sizeof(sql), "INSERT INTO t(body) SELECT $1 FROM generate_series(1, %d)",
							 1 + (arg >> 3));
					run_sql_args(sql, 1, t1, v, NULL);
					break;
				}
				case 1:
					snprintf(sql, sizeof(sql), "DELETE FROM t WHERE id %% %d = 0", 1 + (arg & 7));
					run_sql(sql);
					i++;
					break;
				case 2:
					snprintf(sql, sizeof(sql), "UPDATE t SET body = body || ' %s' WHERE id %% %d = 0",
							 words[arg & 15], 1 + (arg >> 4));
					run_sql(sql);
					i++;
					break;
				case 3:
					run_sql("SELECT bm25_spill_index('t_idx')");
					break;
				case 4:
					run_sql("SELECT bm25_force_merge('t_idx')");
					break;
				case 5:
					run_sql((arg & 1) ? "SELECT bm25_compact('t_idx'::regclass)"
							: "SELECT bm25_compact_step('t_idx'::regclass), bm25_level_counts('t_idx'::regclass), "
							  "bm25_needs_compaction('t_idx'::regclass)");
					i++;
					break;
				case 6:
					snprintf(sql, sizeof(sql),
							 "SELECT id, body <@> to_bm25query('%s %s', 't_idx') FROM t "
							 "ORDER BY body <@> to_bm25query('%s %s', 't_idx') LIMIT %d",
							 words[arg & 15], words[arg >> 4], words[arg & 15], words[arg >> 4], 1 + (arg & 7));
					run_sql(sql);
					i++;
					break;
				case 7:
					run_sql(gucs[arg & 7]);
					i++;
					break;
				case 8:
					run_sql("REINDEX INDEX t_idx");
					break;
				case 9:
					snprintf(sql, sizeof(sql), "SELECT count(*) FROM (SELECT 1 FROM t ORDER BY body <@> "
							 "to_bm25query('%s', 't_idx')) s", words[arg & 15]);
					run_sql(sql);
					i++;
					break;
			}
		}
	}
done:
#endif

	end_input();
	return 0;
}
