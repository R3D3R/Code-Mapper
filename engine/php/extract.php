<?php
/**
 * Code-Mapper PHP fact extractor.
 *
 * Uses PHP's tokenizer (PhpToken::tokenize) only: no code from the analysed project is loaded or executed.
 * Usage: php extract.php <source-root> < profile.json     (prints JSON facts to stdout)
 * The mapper sets _output_format=jsonl to stream one file record per line.
 * The profile (merged by codemap.py) names the framework's request sources, sinks, sanitisers, checks and hooks.
 * Paths in the output are relative to <source-root>.
 */

$root = rtrim( $argv[1] ?? '', '/' );
if ( '' === $root || ! is_dir( $root ) ) {
	fwrite( STDERR, "usage: php extract.php <source-root> < profile.json\n" );
	exit( 1 );
}
$P = json_decode( stream_get_contents( STDIN ) ?: '{}', true ) ?: [];
$format = $P['_output_format'] ?? 'json';
if ( ! in_array( $format, [ 'json', 'jsonl' ], true ) ) {
	fwrite( STDERR, "_output_format must be json or jsonl\n" );
	exit( 1 );
}
$lower_keys = fn( $a ) => array_change_key_case( is_array( $a ) ? array_filter( $a, fn( $v ) => null !== $v ) : [], CASE_LOWER );
$lower_list = fn( $a ) => array_values( array_map( 'strtolower', is_array( $a ) ? $a : [] ) );

define( 'SUPERGLOBALS', $P['superglobals'] ?? [ '$_GET', '$_POST', '$_REQUEST', '$_COOKIE', '$_SERVER', '$_FILES', '$_ENV' ] );
define( 'STORE_SUPERGLOBALS', $P['store_superglobals'] ?? [ '$_SESSION' ] );
define( 'WP_API', ! empty( $P['wordpress_api'] ) );
define( 'REST_PARAM_METHODS', [ 'get_param', 'get_params', 'get_json_params', 'get_body_params', 'get_query_params', 'get_url_params', 'get_file_params', 'get_body', 'get_header', 'get_headers', 'get_attributes' ] );
// a function name passed to these is a name check or notice, not a callback
define( 'NOT_CALLBACK_ARG', $lower_list( $P['not_callback_arg'] ?? [] ) );
define( 'GUARDS', $lower_list( $P['guards'] ?? [] ) );
define( 'GUARD_METHODS', $lower_list( $P['guard_methods'] ?? [] ) );
define( 'GUARD_RX', (string) ( $P['guard_regex'] ?? '' ) );
define( 'HOOK_FIRE', $lower_keys( $P['hook_fire'] ?? [] ) );                // function => kind (name in arg 0)
define( 'HOOK_FIRE_METHODS', $lower_keys( $P['hook_fire_methods'] ?? [] ) ); // method => [kind, name arg index, suffix]
define( 'HOOK_ADD', $lower_keys( $P['hook_add'] ?? [] ) );                  // function => kind (name arg 0, callback arg 1)
define( 'SINK_FUNCS', $lower_keys( $P['sinks'] ?? [] ) );                    // function or class::method => category
define( 'SINK_METHODS', $lower_keys( $P['sink_methods'] ?? [] ) );           // method => [category, receiver regex or '']
define( 'NEW_SINKS', $lower_keys( $P['new_sinks'] ?? [] ) );                 // class => category (new X(...))
define( 'SANITIZERS', $lower_list( $P['sanitizers'] ?? [] ) );
define( 'SAN_METHODS', $lower_list( $P['sanitizer_methods'] ?? [] ) );       // ->m( $x ) returns a sanitised $x
define( 'SQL_FORMAT_METHODS', $lower_keys( $P['sql_format_methods'] ?? [] ) ); // ->prepare( fmt, args ) style: method => receiver regex
define( 'SINK_ARGS', $P['sink_args'] ?? [] );
define( 'KILL_FUNCS', $lower_list( $P['kill_funcs'] ?? [] ) );
define( 'REQUEST_FUNCS', $lower_keys( $P['request_functions'] ?? [] ) );
define( 'REQUEST_RULES', $P['request_methods'] ?? [] );                      // [{recv, methods, label, san:{m: s}, default_arg}]
define( 'STORE_READ', $lower_keys( $P['store_read'] ?? [] ) );
define( 'STORE_WRITE', $lower_keys( $P['store_write'] ?? [] ) );
define( 'URL_FUNCS', $lower_list( $P['url_funcs'] ?? [] ) );
define( 'OUT_FUNCS', $lower_keys( $P['out_funcs'] ?? [ 'printf' => 1, 'vprintf' => 1, 'print_r' => 0, 'var_dump' => 0, 'var_export' => 0 ] ) );
define( 'OUT_ESC', $lower_list( $P['output_escapers'] ?? [] ) );
define( 'LOOSE_RX', (string) ( $P['loose_compare_regex'] ?? '(hash|token|nonce|secret|signature|hmac|passw|activation_key|reset_key|api_key|auth_key|user_key|cookie|\bsig\b)' ) );
define( 'ASSIGN_OPS', [ '=', '.=', '??=', '+=', '-=', '*=', '/=', '|=', '&=', '^=', '%=', '<<=', '>>=', '**=' ] );
define( 'EXTENSIONS', $P['php_extensions'] ?? [ 'php', 'inc', 'module', 'install', 'theme', 'profile', 'engine', 'phtml' ] );
define( 'REQUEST_PROP_RX', (string) ( $P['request_property_regex'] ?? '' ) );
define( 'PARAM_ATTR_RX', (string) ( $P['request_param_attr_regex'] ?? '' ) );
define( 'SKIP_DIRS_RX', (string) ( $P['skip_dirs_regex'] ?? '(^|/)(\.git|\.svn|\.hg|node_modules)(/|$)' ) );

/** Short lower-case key for a called name: namespaces dropped, Class::method kept. */
function short_name( string $name ): string {
	$name = ltrim( $name, '\\' );
	if ( str_contains( $name, '::' ) ) {
		[ $c, $m ] = explode( '::', $name, 2 );
		$c         = substr( $c, (int) strrpos( '\\' . $c, '\\' ) );
		return strtolower( ltrim( $c, '\\' ) . '::' . $m );
	}
	$p = strrpos( $name, '\\' );
	return strtolower( false === $p ? $name : substr( $name, $p + 1 ) );
}
/** Does a guard list or the guard heuristic match this name (function, Class::method or method)? */
function is_guard( string $ln, bool $method ): bool {
	if ( $method ? in_array( $ln, GUARD_METHODS, true ) : in_array( $ln, GUARDS, true ) ) {
		return true;
	}
	if ( '' === GUARD_RX ) {
		return false;
	}
	$m = str_contains( $ln, '::' ) ? substr( $ln, strpos( $ln, '::' ) + 2 ) : $ln;
	return (bool) preg_match( '/' . GUARD_RX . '/i', $m );
}
/**
 * Sink category for a called name, refined by its arguments:
 * header( 'Location: …' ) is a redirect; unserialize( $x, [ 'allowed_classes' => false ] ) cannot create objects.
 * $argText( index ) returns the source text of an argument.
 */
function sink_category( string $ln, callable $argText ): ?string {
	$cat = SINK_FUNCS[ $ln ] ?? null;
	if ( null === $cat ) {
		return null;
	}
	if ( 'header' === $ln && preg_match( '/^[\'"]\s*location\s*:/i', $argText( 0 ) ) ) {
		return 'Redirect';
	}
	if ( 'Deserialisation' === $cat && preg_match( '/allowed_classes[\'"]?\s*=>\s*false/i', $argText( 1 ) ) ) {
		return 'Deserialisation (allowed_classes = false)';
	}
	return $cat;
}
function rx_ok( string $rx, string $s ): bool {
	return '' === $rx || (bool) @preg_match( '/' . $rx . '/i', $s );
}
/** Request-source rule matching a receiver text and method name: [label, rule] or null. */
function request_rule( string $recv, string $ln ): ?array {
	foreach ( REQUEST_RULES as $r ) {
		if ( in_array( $ln, array_map( 'strtolower', $r['methods'] ?? [] ), true ) && rx_ok( $r['recv'] ?? '', $recv ) ) {
			return [ $r['label'] ?? 'request', $r ];
		}
	}
	return null;
}

$files = [];

// The mapper has already selected files and pruned excluded directories. Do not
// walk the tree again or read files the user excluded. Standalone use keeps the
// existing directory walk when no explicit selection was supplied.
if ( array_key_exists( '_source_files', $P ) ) {
	if ( ! is_array( $P['_source_files'] ) ) {
		fwrite( STDERR, "_source_files must be an array of relative file paths\n" );
		exit( 1 );
	}
	foreach ( $P['_source_files'] as $rel_f ) {
		if ( ! is_string( $rel_f ) || '' === $rel_f || str_contains( $rel_f, "\0" ) || preg_match( '#(^[/\\\\]|^[A-Za-z]:|(^|[/\\\\])\.\.([/\\\\]|$))#', $rel_f ) ) {
			fwrite( STDERR, "_source_files must contain paths inside the source root\n" );
			exit( 1 );
		}
		$path = $root . '/' . $rel_f;
		if ( in_array( strtolower( pathinfo( $path, PATHINFO_EXTENSION ) ), EXTENSIONS, true ) && ! preg_match( '#' . SKIP_DIRS_RX . '#', $rel_f ) && is_file( $path ) && ! is_link( $path ) ) {
			$files[] = $path;
		}
	}
} else {
	$it = new RecursiveIteratorIterator( new RecursiveDirectoryIterator( $root, FilesystemIterator::SKIP_DOTS ) );
	foreach ( $it as $f ) {
		$rel_f = substr( $f->getPathname(), strlen( $root ) + 1 );
		if ( in_array( strtolower( $f->getExtension() ), EXTENSIONS, true ) && ! preg_match( '#' . SKIP_DIRS_RX . '#', $rel_f ) && $f->isFile() ) {
			$files[] = $f->getPathname();
		}
	}
}
sort( $files );

function is_name( $t ) {
	return $t->is( [ T_STRING, T_NAME_QUALIFIED, T_NAME_FULLY_QUALIFIED, T_NAME_RELATIVE ] );
}
function is_open( $t ) {
	return ( $t->id < 256 && in_array( $t->text, [ '(', '[', '{' ], true ) ) || $t->is( [ T_CURLY_OPEN, T_DOLLAR_OPEN_CURLY_BRACES, T_ATTRIBUTE ] );
}
function is_close( $t ) {
	return $t->id < 256 && in_array( $t->text, [ ')', ']', '}' ], true );
}
function unq( $s ) {
	if ( strlen( $s ) >= 2 && ( "'" === $s[0] || '"' === $s[0] ) ) {
		return stripcslashes( substr( $s, 1, -1 ) );
	}
	return $s;
}
/** Split the call starting at the '(' at index $o into top-level argument token lists. */
function call_args( array $S, int $o ): array {
	$args = [ [] ];
	$d    = 0;
	$n    = count( $S );
	for ( $i = $o; $i < $n; $i++ ) {
		$t = $S[ $i ];
		if ( is_open( $t ) ) {
			$d++;
			if ( 1 === $d ) {
				continue;
			}
		} elseif ( is_close( $t ) ) {
			$d--;
			if ( 0 === $d ) {
				return [ array_values( array_filter( $args, fn( $a ) => $a ) ), $i ];
			}
		} elseif ( 1 === $d && ',' === $t->text ) {
			$args[] = [];
			continue;
		}
		$args[ count( $args ) - 1 ][] = $t;
	}
	return [ array_values( array_filter( $args ) ), $n - 1 ];
}
/** Arguments as source text, comma separated. */
function args_text( array $args, int $max = 90 ): string {
	return text( array_merge( ...array_map( fn( $a, $k ) => $k ? array_merge( [ new PhpToken( 44, ',' ) ], $a ) : $a, $args ?: [ [] ], array_keys( $args ?: [ [] ] ) ) ), $max );
}
function text( array $toks, int $max = 160 ): string {
	$s    = '';
	$prev = null;
	foreach ( $toks as $t ) {
		$word = preg_match( '/^[\w$\\\\]/', $t->text );
		if ( $prev && $word && preg_match( '/[\w$]$/', $prev ) ) {
			$s .= ' ';
		}
		$s   .= $t->text;
		$prev = $t->text;
		if ( strlen( $s ) > $max ) {
			return substr( $s, 0, $max ) . '…';
		}
	}
	return $s;
}

/** Full path text; token spacing must not change interpolated string contents. */
function expression_text( array $toks ): string {
	$s = '';
	$quoted = false;
	foreach ( $toks as $t ) {
		if ( 34 === $t->id || $t->is( [ T_START_HEREDOC, T_END_HEREDOC ] ) ) {
			$quoted = ! $quoted;
		}
		if ( ! $quoted && preg_match( '/[\w$]$/', $s ) && preg_match( '/^[\w$\\\\]/', $t->text ) ) {
			$s .= ' ';
		}
		$s .= $t->text;
	}
	return $s;
}

/** End of an include operand, excluding enclosing arguments and low-precedence operators. */
function include_end( array $S, array $M, array $closeAfter, int $a, int $b ): int {
	$ternary = 0;
	for ( $j = $a; $j < $b; $j++ ) {
		$t = $S[ $j ];
		if ( isset( $M[ $j ] ) && $M[ $j ] > $j ) {
			$j = $M[ $j ];
		} elseif ( $t->is( [ 59, 44 ] ) || is_close( $t ) || $t->is( [ T_LOGICAL_OR, T_LOGICAL_AND, T_LOGICAL_XOR, T_AS, T_DOUBLE_ARROW ] ) ) {
			return $j;
		} elseif ( 63 === $t->id ) {
			$ternary++;
		} elseif ( 58 === $t->id ) {
			if ( ! $ternary ) {
				return $j;
			}
			$ternary--;
		}
		if ( isset( $closeAfter[ $j ] ) ) {
			return $j + 1;
		}
	}
	return $b;
}

/** Runtime names and calls require review even when no variable token appears. */
function include_dynamic( array $expr ): int {
	foreach ( $expr as $t ) {
		if ( $t->is( T_VARIABLE ) || is_name( $t ) || $t->is( [ T_NEW, T_STATIC ] ) ) {
			return 1;
		}
	}
	return 0;
}
/** Hook name from an argument: literal, or a pattern with {placeholders} for dynamic parts. */
function hook_name( array $a ): array {
	if ( 1 === count( $a ) && $a[0]->is( T_CONSTANT_ENCAPSED_STRING ) ) {
		return [ unq( $a[0]->text ), 0 ];
	}
	$out = '';
	$in  = false;
	$dyn = 0;
	foreach ( $a as $t ) {
		if ( '"' === $t->text ) {
			$in = ! $in;
			continue;
		}
		if ( $t->is( T_CONSTANT_ENCAPSED_STRING ) ) {
			$out .= unq( $t->text );
		} elseif ( $t->is( T_ENCAPSED_AND_WHITESPACE ) ) {
			$out .= $t->text;
		} elseif ( '.' === $t->text && ! $in ) {
			continue;
		} elseif ( $t->is( T_VARIABLE ) ) {
			$out .= '{' . $t->text . '}';
			$dyn  = 1;
		} elseif ( in_array( $t->text, [ '{', '}' ], true ) || $t->is( [ T_CURLY_OPEN, T_DOLLAR_OPEN_CURLY_BRACES ] ) ) {
			continue;
		} elseif ( $t->is( [ T_OBJECT_OPERATOR, T_NULLSAFE_OBJECT_OPERATOR ] ) || ( $t->is( T_STRING ) && str_ends_with( $out, '}' ) ) ) {
			// Part of {$obj->prop}: fold into the previous placeholder.
			$out = rtrim( $out, '}' ) . $t->text . '}';
		} else {
			$out .= '{' . $t->text . '}';
			$dyn  = 1;
		}
	}
	$out = preg_replace( '/\}\{(?=[^$])/', '', $out );
	return [ $out, $dyn ];
}
/** Normalise a callback argument. */
function callback( array $a ): array {
	$n = count( $a );
	if ( 0 === $n ) {
		return [ 'x', '' ];
	}
	if ( 1 === $n && $a[0]->is( T_CONSTANT_ENCAPSED_STRING ) ) {
		$s = unq( $a[0]->text );
		return str_contains( $s, '::' ) ? array_merge( [ 'sm' ], explode( '::', $s, 2 ) ) : [ 'f', $s ];
	}
	if ( $a[0]->is( [ T_FUNCTION, T_FN ] ) || ( $a[0]->is( T_STATIC ) && $n > 1 && $a[1]->is( [ T_FUNCTION, T_FN ] ) ) ) {
		return [ 'cl', '' ];
	}
	// array( X, 'm' ) or [ X, 'm' ]
	$start = ( $a[0]->is( T_ARRAY ) ) ? 2 : ( '[' === $a[0]->text ? 1 : -1 );
	if ( $start > 0 && $n >= $start + 5 && '$this' === $a[ $start ]->text && $a[ $start + 1 ]->is( T_OBJECT_OPERATOR )
		&& $a[ $start + 2 ]->is( T_STRING ) && ',' === $a[ $start + 3 ]->text && $a[ $start + 4 ]->is( T_CONSTANT_ENCAPSED_STRING ) ) {
		return [ 'pm', $a[ $start + 2 ]->text, unq( $a[ $start + 4 ]->text ) ];
	}
	if ( $start > 0 && $n >= $start + 3 ) {
		$x = $a[ $start ];
		$c = $a[ $start + 1 ];
		$m = $a[ $start + 2 ];
		if ( ',' === $c->text && $m->is( T_CONSTANT_ENCAPSED_STRING ) ) {
			$meth = unq( $m->text );
			if ( '$this' === $x->text ) {
				return [ 'tm', $meth ];
			}
			if ( $x->is( T_CONSTANT_ENCAPSED_STRING ) ) {
				return [ 'sm', unq( $x->text ), $meth ];
			}
			if ( is_name( $x ) && $n > $start + 4 && '::' === $a[ $start + 1 ]->text ) {
				return [ 'sm', $x->text, $meth ];
			}
			return [ 'om', $meth, $x->text ];
		}
		// array( 'Class', 'm' ) where the first element is Foo::class
		if ( is_name( $x ) && '::' === $c->text && $n >= $start + 5 && $a[ $start + 4 ]->is( T_CONSTANT_ENCAPSED_STRING ) ) {
			return [ 'sm', $x->text, unq( $a[ $start + 4 ]->text ) ];
		}
	}
	// first-class callable syntax: foo(...)
	if ( $n >= 3 && is_name( $a[0] ) && '(' === $a[1]->text && $a[2]->is( T_ELLIPSIS ) ) {
		return [ 'f', ltrim( $a[0]->text, '\\' ) ];
	}
	return [ 'x', text( $a, 80 ) ];
}
/** Direct string keys of an array literal (tokens of one value) => value tokens. */
function arr_keys( array $a ): array {
	$n = count( $a );
	if ( ! $n ) {
		return [];
	}
	$o = $a[0]->is( T_ARRAY ) ? 1 : 0;
	if ( ! isset( $a[ $o ] ) || ! in_array( $a[ $o ]->text, [ '(', '[' ], true ) ) {
		return [];
	}
	$out = [];
	$d   = 0;
	$key = null;
	$val = [];
	for ( $i = $o + 1; $i < $n; $i++ ) {
		$t = $a[ $i ];
		if ( 0 === $d && ( ',' === $t->text || ( is_close( $t ) ) ) ) {
			if ( null !== $key ) {
				$out[ $key ] = $val;
			}
			$key = null;
			$val = [];
			if ( is_close( $t ) ) {
				break;
			}
			continue;
		}
		if ( 0 === $d && null === $key && $t->is( T_CONSTANT_ENCAPSED_STRING ) && isset( $a[ $i + 1 ] ) && $a[ $i + 1 ]->is( T_DOUBLE_ARROW ) ) {
			$key = unq( $t->text );
			$i++;
			continue;
		}
		if ( is_open( $t ) ) {
			$d++;
		} elseif ( is_close( $t ) ) {
			$d--;
		}
		$val[] = $t;
	}
	return $out;
}
/** Parameter specs from a REST 'args' value: literal array => [[name, type, format, enum, required, sanitize, validate, default]], else the expression. */
function arg_specs( array $val ): array {
	$ks = arr_keys( $val );
	if ( ! $ks ) {
		return [ 'x', text( $val, 120 ) ];
	}
	$rows = [];
	foreach ( $ks as $name => $v ) {
		$p      = arr_keys( $v );
		$rows[] = [ $name, isset( $p['type'] ) ? text( $p['type'], 40 ) : '', isset( $p['format'] ) ? text( $p['format'], 30 ) : '', isset( $p['enum'] ) ? text( $p['enum'], 80 ) : '',
			isset( $p['required'] ) ? text( $p['required'], 10 ) : '', isset( $p['sanitize_callback'] ) ? text( $p['sanitize_callback'], 60 ) : '', isset( $p['validate_callback'] ) ? text( $p['validate_callback'], 60 ) : '', $p ? '' : text( $v, 60 ) ];
	}
	return [ 'a', $rows ];
}
/** REST route endpoints from the third register_rest_route() argument. */
function rest_endpoints( array $a ): array {
	$eps = [];
	$cur = null;
	$n   = count( $a );
	for ( $i = 0; $i < $n - 2; $i++ ) {
		$t = $a[ $i ];
		if ( ! $t->is( T_CONSTANT_ENCAPSED_STRING ) || ! $a[ $i + 1 ]->is( T_DOUBLE_ARROW ) ) {
			continue;
		}
		$key = unq( $t->text );
		if ( ! in_array( $key, [ 'methods', 'callback', 'permission_callback', 'args' ], true ) ) {
			continue;
		}
		// value tokens until ',' at depth 0 (relative) or an unmatched closer
		$val = [];
		$d   = 0;
		for ( $j = $i + 2; $j < $n; $j++ ) {
			$u = $a[ $j ];
			if ( is_open( $u ) ) {
				$d++;
			} elseif ( is_close( $u ) ) {
				if ( 0 === $d ) {
					break;
				}
				$d--;
			} elseif ( ',' === $u->text && 0 === $d ) {
				break;
			}
			$val[] = $u;
		}
		if ( 'methods' === $key || null === $cur || isset( $cur[ $key ] ) ) {
			if ( null !== $cur ) {
				$eps[] = $cur;
			}
			$cur = [];
		}
		$cur[ $key ] = 'methods' === $key ? text( $val, 80 ) : ( 'args' === $key ? arg_specs( $val ) : callback( $val ) );
		if ( 'args' === $key ) {
			$i = $j - 1;
		}
	}
	if ( null !== $cur ) {
		$eps[] = $cur;
	}
	return $eps;
}


// ============================================================== data flow (intra-procedural, summarised per function)
// Taint origins: Q|<request source>  P|<param index>  S|<store kind>|<key>  R|<call name>|<line>|<n> (call result,
// resolved later by the generator)  V|<variable> (value of unknown origin)  #<SQL clause> (SQL built after ORDER BY etc.).
// Each origin carries the list of sanitisers/escapers applied to it.
function out_context( string $s ): string {
	$s = substr( $s, -400 );
	if ( preg_match( '/<script\b[^>]*>(?:(?!<\/script).)*$/is', $s ) ) {
		return 'JS';
	}
	if ( preg_match( '/<style\b[^>]*>(?:(?!<\/style).)*$/is', $s ) ) {
		return 'CSS';
	}
	if ( preg_match( '/<[a-z][^<>]*\son\w+\s*=\s*["\']?[^"\'<>]*$/is', $s ) ) {
		return 'JS attribute';
	}
	if ( preg_match( '/<[a-z][^<>]*\s(?:href|src|action|formaction|srcset|poster|data|xlink:href|cite|background|content)\s*=\s*["\']?[^"\'<>]*$/is', $s ) ) {
		return 'URL attribute';
	}
	if ( preg_match( '/<[a-z][^<>]*\s[\w:.-]+\s*=\s*(["\'])[^"\'<>]*$/is', $s ) ) {
		return 'attribute';
	}
	if ( preg_match( '/<[a-z][^<>]*\s[\w:.-]+\s*=\s*$/is', $s ) ) {
		return 'unquoted attribute';
	}
	if ( preg_match( '/<[a-z][^<>]*$/is', $s ) ) {
		return 'inside tag';
	}
	return 'HTML';
}

final class Flow {
	public array $env = [];  // variable/property => [taint origin => applied sanitisers]
	private array $paths = [];  // Local variable => bounded symbolic path alternatives at this point.
	public array $includePaths = [];  // Include token index => operand after local substitutions.
	private int $conditionalUntil = -1;
	private int $pathBlockedUntil = -1;  // Nested declarations have their own variable scope.
	private array $closureScopes = [];  // End token and outer state restored after each closure.
	public array $fl = [];   // [category, name, line, [[argIdx, taint]], extra]
	public array $ca = [];   // [name, line, n, [[argIdx, taint]]]
	public array $o = [];    // unescaped output: [line, context, [labels], text]
	public array $ret = [];  // taint merged from return expressions
	public array $st = [];   // store: [kind, key, line, op]
	public array $lc = [];   // loose comparisons on token-like values: [line, text]
	public array $src = [];  // request reads found by the data-flow walk (property-style sources)
	private array $seen = [];  // token indices whose facts were already recorded
	private array $occ = [];   // call name/line => occurrence number
	private int $depth = 0;    // nested blocks require conservative assignment merging
	public array $skip = [];   // declaration start => end token; omit from top-level flow
	public array $bound = [];  // parameter name => request-binding attribute

	public function __construct( private array $S, private array $M, private array $closeAfter, private array $htmlBefore, private bool $trackPaths = false ) {}

	public static function merge( array &$t, array $u ): void {
		// A sanitiser is guaranteed only when every merged path applied it.
		foreach ( $u as $o => $s ) {
			$t[ $o ] = isset( $t[ $o ] ) ? array_values( array_intersect( $t[ $o ], $s ) ) : $s;
		}
	}
	public static function san( array $t, string $l ): array {
		foreach ( $t as $o => $s ) {
			if ( '#' !== $o[0] && ! in_array( $l, $s, true ) ) {
				$s[]      = $l;
				$t[ $o ] = $s;
			}
		}
		return $t;
	}
	public static function enc( array $t, bool $keepV = false ): array {
		$r = [];
		foreach ( $t as $o => $s ) {
			if ( $keepV || 'V' !== $o[0] ) {
				$r[] = [ (string) $o, $s ];
			}
		}
		return $r;
	}
	private function args( int $open, int $close ): array {
		$r = [];
		$s = $open + 1;
		for ( $j = $open + 1; $j < $close; $j++ ) {
			$x = $this->S[ $j ];
			if ( isset( $this->M[ $j ] ) && $this->M[ $j ] > $j ) {
				$j = $this->M[ $j ];
				continue;
			}
			if ( ',' === $x->text ) {
				$r[] = [ $s, $j ];
				$s   = $j + 1;
			}
		}
		if ( $s < $close ) {
			$r[] = [ $s, $close ];
		}
		return $r;
	}
	private function lit( array $range ): ?string {
		[ $a, $b ] = $range;
		return ( $b === $a + 1 && $this->S[ $a ]->is( T_CONSTANT_ENCAPSED_STRING ) ) ? unq( $this->S[ $a ]->text ) : null;
	}
	private function keyOf( array $range ): string {
		return hook_name( array_slice( $this->S, $range[0], $range[1] - $range[0] ) )[0];
	}
	public function stmtEnd( int $i, int $b, bool $comma = false ): int {
		for ( $j = $i; $j < $b; $j++ ) {
			$x = $this->S[ $j ];
			if ( isset( $this->M[ $j ] ) && $this->M[ $j ] > $j ) {
				$j = $this->M[ $j ];
				if ( isset( $this->closeAfter[ $j ] ) ) {
					return $j + 1;
				}
				continue;
			}
			if ( ';' === $x->text || is_close( $x ) || ( $comma && ',' === $x->text ) || $x->is( T_AS ) || ( $comma && $x->is( T_DOUBLE_ARROW ) ) ) {
				return $j;
			}
			if ( isset( $this->closeAfter[ $j ] ) ) {
				return $j + 1;
			}
		}
		return $b;
	}

	/** Taint of the expression in tokens [a, b). */
	public function tx( int $a, int $b ): array {
		$t    = [];
		$cast = '';
		$lit  = '';
		for ( $i = $a; $i < $b; $i++ ) {
			$u = $this->S[ $i ];
			if ( $u->is( [ T_INT_CAST, T_DOUBLE_CAST ] ) ) {
				$cast = 'int cast';
				continue;
			}
			if ( $u->is( T_BOOL_CAST ) ) {
				$cast = 'kill';
				continue;
			}
			if ( $u->is( [ T_ISSET, T_EMPTY ] ) ) {
				$i = $this->M[ $i + 1 ] ?? $i;
				continue;
			}
			if ( $u->is( T_CONSTANT_ENCAPSED_STRING ) ) {
				$lit .= unq( $u->text );
				continue;
			}
			if ( $u->is( T_ENCAPSED_AND_WHITESPACE ) ) {
				$lit .= $u->text;
				continue;
			}
			if ( $u->is( T_FUNCTION ) ) {   // closure: its body is analysed with the enclosing function
				for ( $j = $i; $j < $b && '{' !== $this->S[ $j ]->text; $j++ ) {
					if ( isset( $this->M[ $j ] ) && $this->M[ $j ] > $j ) {
						$j = $this->M[ $j ];
					}
				}
				$i = $this->M[ $j ] ?? $j;
				continue;
			}
			if ( $u->is( T_FN ) ) {
				break;
			}
			[ $ot, $j ] = $this->operand( $i, $b );
			if ( null === $ot ) {
				continue;
			}
			if ( 'kill' === $cast ) {
				$ot = [];
			} elseif ( '' !== $cast ) {
				$ot = self::san( $ot, $cast );
			}
			$cast = '';
			if ( $ot && preg_match( '/\b(ORDER\s+BY|GROUP\s+BY|LIMIT|OFFSET|IN\s*\()\s*[`\'"(]?\s*$/i', $lit, $mm ) ) {
				$ot[ '#' . strtoupper( preg_replace( '/\s+/', ' ', rtrim( $mm[1], ' (' ) ) ) . ( str_ends_with( rtrim( $mm[1] ), '(' ) ? ' ()' : '' ) ] = [];
			}
			$lit = '';
			self::merge( $t, $ot );
			$i = $j;
		}
		return $t;
	}

	/** One operand starting at i: [taint or null if not an operand, last index]. */
	public function operand( int $i, int $b ): array {
		$S = $this->S;
		$u = $S[ $i ];
		if ( $u->is( [ T_INCLUDE, T_INCLUDE_ONCE, T_REQUIRE, T_REQUIRE_ONCE ] ) ) {
			$end = include_end( $S, $this->M, $this->closeAfter, $i + 1, $b );
			if ( ! isset( $this->seen[ $i ] ) ) {
				$this->seen[ $i ] = 1;
				$this->includePaths[ $i ] = $this->pathExpr( $i + 1, $end );
				$this->sink( 'Dynamic include', strtolower( $u->text ), $u->line, [ $this->tx( $i + 1, $end ) ] );
			}
			// The included file's return value is not its pathname.
			return [ [], max( $i, $end - 1 ) ];
		}
		if ( '(' === $u->text ) {
			$m = $this->M[ $i ] ?? $i;
			return [ $this->tx( $i + 1, $m ), $m ];
		}
		if ( '[' === $u->text || ( $u->is( [ T_ARRAY, T_LIST ] ) && isset( $S[ $i + 1 ] ) && '(' === $S[ $i + 1 ]->text ) ) {
			$o = '[' === $u->text ? $i : $i + 1;
			$m = $this->M[ $o ] ?? $o;
			return [ $this->tx( $o + 1, $m ), $m ];
		}
		if ( $u->is( T_NEW ) ) {
			$j = $i + 1;
			if ( isset( $S[ $j ] ) && ( is_name( $S[ $j ] ) || $S[ $j ]->is( [ T_STATIC, T_VARIABLE ] ) ) ) {
				$j++;
			}
			if ( isset( $S[ $j ] ) && '(' === $S[ $j ]->text ) {
				$m   = $this->M[ $j ] ?? $j;
				$cls = short_name( $S[ $i + 1 ]->text );
				if ( isset( NEW_SINKS[ $cls ] ) && ! isset( $this->seen[ $i ] ) ) {
					$this->seen[ $i ] = 1;
					$this->sink( NEW_SINKS[ $cls ], 'new ' . ltrim( $S[ $i + 1 ]->text, '\\' ), $u->line, array_map( fn( $r ) => $this->tx( $r[0], $r[1] ), $this->args( $j, $m ) ) );
				}
				return $this->chain( $i, $this->tx( $j + 1, $m ), $m, $b );
			}
			return [ [], $j - 1 ];
		}
		if ( $u->is( T_VARIABLE ) ) {
			return $this->varop( $i, $b );
		}
		if ( is_name( $u ) || $u->is( T_STATIC ) ) {
			$n = $S[ $i + 1 ] ?? null;
			if ( $n && '(' === $n->text && ! $u->is( T_STATIC ) ) {
				[ $ct, $cm ] = $this->callop( ltrim( $u->text, '\\' ), $i + 1, $i );
				return $this->chain( $i, $ct, $cm, $b );
			}
			if ( $n && $n->is( T_DOUBLE_COLON ) && isset( $S[ $i + 3 ] ) && '(' === $S[ $i + 3 ]->text ) {
				[ $ct, $cm ] = $this->callop( ltrim( $u->text, '\\' ) . '::' . $S[ $i + 2 ]->text, $i + 3, $i + 2 );
				return $this->chain( $i, $ct, $cm, $b );
			}
			if ( $n && $n->is( T_DOUBLE_COLON ) ) {
				return [ [], $i + 2 ];
			}
			return [ [], $i ];
		}
		return [ null, $i ];
	}

	/** Method calls and property reads chained on a call result: foo()->bar->baz( … ). */
	private function chain( int $i, array $t, int $m, int $b ): array {
		$S = $this->S;
		while ( $m + 2 < $b && $S[ $m + 1 ]->is( [ T_OBJECT_OPERATOR, T_NULLSAFE_OBJECT_OPERATOR ] ) && $S[ $m + 2 ]->is( T_STRING ) ) {
			if ( isset( $S[ $m + 3 ] ) && '(' === $S[ $m + 3 ]->text ) {
				[ $t, $m ] = $this->methop( text( array_slice( $S, $i, $m + 1 - $i ), 120 ), '', $S[ $m + 2 ]->text, $m + 3, $m + 2, $t );
				continue;
			}
			$m += 2;
		}
		return [ $t, $m ];
	}

	private function varop( int $i, int $b ): array {
		$S    = $this->S;
		$base = $S[ $i ]->text;
		if ( $i > 0 && '$' === $S[ $i - 1 ]->text ) {
			return [ [], $i ];
		}
		$sg  = in_array( $base, SUPERGLOBALS, true );
		$ssg = in_array( $base, STORE_SUPERGLOBALS, true );
		if ( $sg ) {
			$t = [ 'Q|' . $base => [] ];
		} elseif ( $ssg ) {
			$t = [ 'S|' . strtolower( ltrim( $base, '$_' ) ) . '|*' => [] ];
		} elseif ( isset( $this->env[ $base ] ) ) {
			$t = $this->env[ $base ];
		} elseif ( '$this' === $base ) {
			$t = [];
		} else {
			$t = [ 'V|' . $base => [] ];
		}
		$rest = isset( $this->env['$request'] ) && isset( $this->env['$request']['Q|REST[*]'] );
		$j    = $i;
		while ( $j + 1 < $b ) {
			$n = $S[ $j + 1 ];
			if ( '[' === $n->text || '{' === $n->text ) {
				$m = $this->M[ $j + 1 ] ?? ( $j + 1 );
				$k = ( $m === $j + 3 ) ? $this->lit( [ $j + 2, $j + 3 ] ) : null;
				if ( '' !== REQUEST_PROP_RX && $j > $i && preg_match( '/' . REQUEST_PROP_RX . '/i', text( array_slice( $S, $i, $j + 1 - $i ), 120 ) ) ) {
					$lab = preg_replace( '/^\$this->/', '', text( array_slice( $S, $i, $j + 1 - $i ), 120 ) );
					$t   = [ 'Q|' . $lab . '[' . ( $k ?? '*' ) . ']' => [] ];
					if ( ! isset( $this->seen[ $j + 1 ] ) ) {
						$this->seen[ $j + 1 ] = 1;
						$this->src[]          = [ $lab, $k ?? '', $S[ $i ]->line ];
					}
				} elseif ( $j === $i && $sg ) {
					$t = [ 'Q|' . $base . '[' . ( $k ?? '*' ) . ']' => [] ];
				} elseif ( $j === $i && $ssg ) {
					$kind = strtolower( ltrim( $base, '$_' ) );
					$t    = [ 'S|' . $kind . '|' . ( $k ?? '*' ) => [] ];
					if ( ! isset( $this->seen[ $j + 1 ] ) ) {
						$this->seen[ $j + 1 ] = 1;
						$this->st[]           = [ $kind, $k ?? '*', $S[ $i ]->line, 'r' ];
					}
				} elseif ( $j === $i && '$request' === $base && $rest ) {
					$t = [ 'Q|REST[' . ( $k ?? '*' ) . ']' => [] ];
				} else {
					$this->tx( $j + 2, $m ); // record calls inside the index
				}
				$j = $m;
				continue;
			}
			if ( $n->is( [ T_OBJECT_OPERATOR, T_NULLSAFE_OBJECT_OPERATOR ] ) && isset( $S[ $j + 2 ] ) ) {
				$p = $S[ $j + 2 ];
				if ( isset( $S[ $j + 3 ] ) && '(' === $S[ $j + 3 ]->text && $p->is( T_STRING ) ) {
					[ $t, $j ] = $this->methop( text( array_slice( $S, $i, $j + 1 - $i ), 80 ), $j === $i ? $base : '', $p->text, $j + 3, $j + 2, $t );
					continue;
				}
				if ( $p->is( T_STRING ) ) {
					if ( $j === $i ) {
						$key = $base . '->' . $p->text;
						if ( isset( $this->env[ $key ] ) ) {
							$t = $this->env[ $key ];
						} elseif ( '$this' === $base ) {
							$t = [ 'V|' . $key => [] ];
						}
					}
					$j += 2;
					continue;
				}
				break;
			}
			if ( $n->is( T_DOUBLE_COLON ) ) {
				$j += 2;
				continue;
			}
			if ( '(' === $n->text ) {   // $fn( … ): variable function
				$m = $this->M[ $j + 1 ] ?? ( $j + 1 );
				$this->tx( $j + 2, $m );
				$t = [];
				$j = $m;
				continue;
			}
			break;
		}
		return [ $t, $j ];
	}

	private function callsite( string $name, int $line, array $ta ): string {
		// Return origins distinguish repeated calls on the same source line.
		$k   = ( $this->occ[ $name . '|' . $line ] = ( $this->occ[ $name . '|' . $line ] ?? 0 ) + 1 );
		$row = [];
		foreach ( $ta as $idx => $t ) {
			$e = self::enc( $t );
			if ( $e ) {
				$row[] = [ $idx, $e ];
			}
		}
		if ( $row ) {
			$this->ca[] = [ $name, $line, $k, $row ];
		}
		return 'R|' . $name . '|' . $line . '|' . $k;
	}
	private function sink( string $cat, string $name, int $line, array $ta, bool $keepV = false, string $extra = '' ): void {
		$row = [];
		foreach ( $ta as $idx => $t ) {
			if ( isset( SINK_ARGS[ $cat ] ) && ! in_array( $idx, SINK_ARGS[ $cat ], true ) ) {
				continue;
			}
			$e = self::enc( $t, $keepV );
			if ( $e ) {
				$row[] = [ $idx, $e ];
			}
		}
		if ( $row ) {
			$this->fl[] = [ $cat, $name, $line, $row, $extra ];
		}
	}

	private function methop( string $recv, string $base, string $name, int $open, int $nameIdx, array $rt ): array {
		$m    = $this->M[ $open ] ?? $open;
		$ln   = strtolower( $name );
		$line = $this->S[ $nameIdx ]->line;
		$seen = isset( $this->seen[ $nameIdx ] );
		$this->seen[ $nameIdx ] = 1;
		$args = $this->args( $open, $m );
		if ( WP_API && '$request' === $base && isset( $this->env['$request']['Q|REST[*]'] ) && in_array( $ln, REST_PARAM_METHODS, true ) ) {
			$k = isset( $args[0] ) ? $this->lit( $args[0] ) : null;
			$lab = in_array( $ln, [ 'get_header', 'get_headers' ], true ) ? 'REST header[' . ( $k ?? '*' ) . ']' : ( 'get_file_params' === $ln ? 'REST files' : 'REST[' . ( 'get_param' === $ln && null !== $k ? $k : '*' ) . ']' );
			return [ [ 'Q|' . $lab => [] ], $m ];
		}
		$rq = request_rule( $recv, $ln );
		if ( $rq ) {
			[ $lab, $rule ] = $rq;
			$k   = isset( $args[0] ) ? $this->lit( $args[0] ) : null;
			$src = [ 'Q|' . $lab . ( null !== $k ? '[' . $k . ']' : '' ) => [] ];
			$cast = ( $rule['san'] ?? [] )[ $ln ] ?? null;
			if ( null === $cast && isset( $rule['filter_arg'] ) && in_array( $ln, array_map( 'strtolower', $rule['filter_methods'] ?? [ 'get' ] ), true ) ) {
				// Joomla style: get( name, default, filter ) cleans the value with the named filter (default 'cmd')
				$f    = isset( $args[ $rule['filter_arg'] ] ) ? strtolower( (string) $this->lit( $args[ $rule['filter_arg'] ] ) ) : strtolower( (string) ( $rule['filter_default'] ?? '' ) );
				$safe = $rule['filter_safe'] ?? [ 'int', 'integer', 'uint', 'float', 'double', 'bool', 'boolean', 'word', 'alnum', 'cmd', 'base64' ];
				$cast = in_array( $f, $safe, true ) ? 'filtered (' . $f . ')' : ( in_array( $f, $rule['filter_partial'] ?? [ 'string', 'safehtml', 'path', 'username', 'trim', 'html' ], true ) ? 'filtered (' . $f . ', partial)' : null );
			}
			if ( null === $cast && isset( $rule['default_arg'], $args[ $rule['default_arg'] ] ) ) {
				[ $da, $db ] = $args[ $rule['default_arg'] ];
				$dt          = strtolower( text( array_slice( $this->S, $da, $db - $da ), 20 ) );
				$cast        = preg_match( '/^-?\d+(\.\d+)?$|^(true|false)$/', $dt ) ? 'int cast' : null;
			}
			array_map( fn( $r ) => $this->tx( $r[0], $r[1] ), $args );
			return [ $cast ? self::san( $src, $cast ) : $src, $m ];
		}
		$ta = array_map( fn( $r ) => $this->tx( $r[0], $r[1] ), $args );
		if ( ! $seen ) {
			$this->invalidatePathArgs( $args );
		}
		$lr = strtolower( $recv );
		if ( in_array( $ln, SAN_METHODS, true ) ) {
			return [ self::san( $ta[0] ?? [], '->' . $ln ), $m ];
		}
		if ( isset( SQL_FORMAT_METHODS[ $ln ] ) && rx_ok( SQL_FORMAT_METHODS[ $ln ], $lr ) ) {
			$r = $ta[0] ?? [];
			foreach ( array_slice( $ta, 1 ) as $x ) {
				self::merge( $r, self::san( $x, 'prepare' ) );
			}
			if ( ! $seen ) {
				$this->sink( 'SQL prepare() format', '->prepare', $line, [ $ta[0] ?? [] ], true );
			}
			return [ $r, $m ];
		}
		if ( 'esc_like' === $ln ) {
			return [ self::san( $ta[0] ?? [], 'esc_like' ), $m ];
		}
		if ( ! $seen && isset( SINK_METHODS[ $ln ] ) ) {
			[ $cat, $need ] = SINK_METHODS[ $ln ];
			if ( rx_ok( $need, $lr ) ) {
				$this->sink( $cat, '->' . $name, $line, $ta, 'Raw SQL call' === $cat );
			}
		}
		if ( $seen ) {
			$k = $this->occ[ '->' . $name . '|' . $line ] ?? 1;
			return [ [ 'R|->' . $name . '|' . $line . '|' . $k => [] ], $m ];
		}
		return [ [ $this->callsite( '->' . $name, $line, $ta ) => [] ], $m ];
	}

	private function callop( string $name, int $open, int $nameIdx ): array {
		$m    = $this->M[ $open ] ?? $open;
		$ln   = short_name( $name );
		$line = $this->S[ $nameIdx ]->line;
		$seen = isset( $this->seen[ $nameIdx ] );
		$this->seen[ $nameIdx ] = 1;
		$args = $this->args( $open, $m );
		if ( in_array( $ln, [ 'isset', 'empty', 'array', 'list', 'exit', 'die', 'unset' ], true ) ) {
			$ta = array_map( fn( $r ) => $this->tx( $r[0], $r[1] ), $args );
			if ( ! $seen && in_array( $ln, [ 'exit', 'die' ], true ) && $ta ) {
				$this->output( $line, [ $ta[0] ], 'HTML', 'exit(' . text( array_slice( $this->S, $args[0][0], $args[0][1] - $args[0][0] ), 60 ) . ')' );
			}
			return [ in_array( $ln, [ 'array', 'list' ], true ) && $ta ? array_merge( ...$ta ) : [], $m ];
		}
		$ta = array_map( fn( $r ) => $this->tx( $r[0], $r[1] ), $args );
		if ( ! $seen && ! in_array( strtolower( ltrim( $name, '\\' ) ), [ 'dirname', 'basename', 'realpath', 'trim', 'rtrim', 'ltrim', 'str_replace', 'strtr', 'sprintf', 'vsprintf', 'file_exists', 'is_file', 'is_dir', 'strlen', 'defined' ], true ) ) {
			$this->invalidatePathArgs( $args );
		}
		if ( in_array( $ln, KILL_FUNCS, true ) || str_starts_with( $ln, 'is_' ) || str_starts_with( $ln, 'ctype_' ) || str_starts_with( $ln, 'has_' ) ) {
			if ( ! $seen && in_array( $ln, [ 'preg_match', 'preg_match_all' ], true ) && isset( $args[2] ) && $this->S[ $args[2][0] ]->is( T_VARIABLE ) ) {
				$this->env[ $this->S[ $args[2][0] ]->text ] ??= [];
				self::merge( $this->env[ $this->S[ $args[2][0] ]->text ], $ta[1] ?? [] );
			}
			return [ [], $m ];
		}
		if ( 'array_map' === $ln && isset( $args[0] ) && in_array( strtolower( (string) $this->lit( $args[0] ) ), SANITIZERS, true ) ) {
			return [ self::san( $ta[1] ?? [], strtolower( $this->lit( $args[0] ) ) ), $m ];
		}
		if ( in_array( $ln, SANITIZERS, true ) ) {
			$r = $ta[0] ?? [];
			if ( in_array( $ln, [ 'filter_var' ], true ) ) {
				$ln = 'filter_var(' . ( isset( $args[1] ) ? text( array_slice( $this->S, $args[1][0], $args[1][1] - $args[1][0] ), 40 ) : '' ) . ')';
			}
			return [ self::san( $r, $ln ), $m ];
		}
		if ( 'file_get_contents' === $ln && isset( $args[0] ) && 'php://input' === $this->lit( $args[0] ) ) {
			return [ [ 'Q|php://input' => [] ], $m ];
		}
		if ( isset( REQUEST_FUNCS[ $ln ] ) ) {
			$rf  = REQUEST_FUNCS[ $ln ];
			$lab = is_array( $rf ) ? ( $rf['label'] ?? $ln ) : $rf;
			$src = [ 'Q|' . $lab . ( isset( $args[0] ) && null !== $this->lit( $args[0] ) ? '[' . $this->lit( $args[0] ) . ']' : '' ) => [] ];
			if ( is_array( $rf ) && isset( $rf['default_arg'], $args[ $rf['default_arg'] ] ) && preg_match( '/^-?\d+(\.\d+)?$|^(true|false)$/i', text( array_slice( $this->S, $args[ $rf['default_arg'] ][0], $args[ $rf['default_arg'] ][1] - $args[ $rf['default_arg'] ][0] ), 20 ) ) ) {
				$src = self::san( $src, 'int cast' );
			}
			if ( is_array( $rf ) && isset( $rf['filter_arg'] ) ) {
				// Moodle style: required_param( name, PARAM_INT ) cleans the value with the named type
				$f = isset( $args[ $rf['filter_arg'] ] ) ? strtolower( text( array_slice( $this->S, $args[ $rf['filter_arg'] ][0], $args[ $rf['filter_arg'] ][1] - $args[ $rf['filter_arg'] ][0] ), 40 ) ) : strtolower( (string) ( $rf['filter_default'] ?? '' ) );
				$f = preg_replace( '/^.*::/', '', $f );
				if ( in_array( $f, array_map( 'strtolower', $rf['filter_safe'] ?? [] ), true ) ) {
					$src = self::san( $src, 'filtered (' . $f . ')' );
				} elseif ( in_array( $f, array_map( 'strtolower', $rf['filter_partial'] ?? [] ), true ) ) {
					$src = self::san( $src, 'filtered (' . $f . ', partial)' );
				}
			}
			return [ $src, $m ];
		}
		if ( 'parse_str' === $ln || 'wp_parse_str' === $ln ) {
			if ( isset( $args[1] ) && $this->S[ $args[1][0] ]->is( T_VARIABLE ) ) {
				$this->env[ $this->S[ $args[1][0] ]->text ] ??= [];
				self::merge( $this->env[ $this->S[ $args[1][0] ]->text ], $ta[0] ?? [] );
			}
		}
		if ( isset( STORE_READ[ $ln ] ) ) {
			[ $kind, $ka ] = STORE_READ[ $ln ];
			if ( '*' === $kind ) {
				$kind = ( isset( $args[0] ) ? ( $this->lit( $args[0] ) ?? '{type}' ) : '{type}' ) . '_meta';
			}
			if ( isset( $args[ $ka ] ) ) {
				$key = $this->keyOf( $args[ $ka ] );
				if ( ! $seen ) {
					$this->st[] = [ $kind, $key, $line, 'r' ];
				}
				return [ [ 'S|' . $kind . '|' . $key => [] ], $m ];
			}
		}
		if ( ! $seen && isset( STORE_WRITE[ $ln ] ) ) {
			[ $kind, $ka, $va ] = STORE_WRITE[ $ln ];
			if ( '*' === $kind ) {
				$kind = ( isset( $args[0] ) ? ( $this->lit( $args[0] ) ?? '{type}' ) : '{type}' ) . '_meta';
			}
			if ( isset( $args[ $ka ] ) ) {
				$key        = $this->keyOf( $args[ $ka ] );
				$this->st[] = [ $kind, $key, $line, 'w' ];
				$this->sink( 'Stored data write', $kind . ':' . $key, $line, [ $va => $ta[ $va ] ?? [] ] );
			}
		}
		if ( ! $seen ) {
			$cat = sink_category( $ln, fn( $k ) => isset( $args[ $k ] ) ? text( array_slice( $this->S, $args[ $k ][0], $args[ $k ][1] - $args[ $k ][0] ), 200 ) : '' );
			if ( null !== $cat && ! in_array( $cat, [ 'Option / setting write' ], true ) ) {
				$this->sink( $cat, $name, $line, $ta );
			}
			if ( in_array( $ln, URL_FUNCS, true ) ) {
				$this->sink( 'URL builder', $name, $line, $ta );
			}
			if ( isset( OUT_FUNCS[ $ln ] ) && $ta ) {
				$fmt = isset( $args[0] ) ? (string) $this->lit( $args[0] ) : '';
				$pre = str_contains( $fmt, '%' ) ? substr( $fmt, 0, strpos( $fmt, '%' ) ) : '';
				$this->output( $line, OUT_FUNCS[ $ln ] ? array_slice( $ta, 1 ) : [ $ta[0] ], out_context( $pre ), $name . '(…)' );
			}
			if ( WP_API && in_array( $ln, [ 'register_setting' ], true ) && isset( $args[1] ) ) {
				$this->st[] = [ 'option', $this->keyOf( $args[1] ), $line, 'reg' ];
			}
			if ( WP_API && in_array( $ln, [ 'register_meta', 'register_post_meta', 'register_term_meta' ], true ) && isset( $args[1] ) ) {
				$kind = 'register_meta' === $ln ? ( ( $this->lit( $args[0] ) ?? '{type}' ) . '_meta' ) : ( 'register_post_meta' === $ln ? 'post_meta' : 'term_meta' );
				$rest = isset( $args[2] ) && preg_match( "/'show_in_rest'\s*=>\s*(?!false)/", text( array_slice( $this->S, $args[2][0], $args[2][1] - $args[2][0] ), 4000 ) );
				$this->st[] = [ $kind, $this->keyOf( $args[1] ), $line, $rest ? 'reg-rest' : 'reg' ];
			}
		}
		if ( $seen ) {
			$k = $this->occ[ $name . '|' . $line ] ?? 1;
			return [ [ 'R|' . $name . '|' . $line . '|' . $k => [] ], $m ];
		}
		return [ [ $this->callsite( $name, $line, $ta ) => [] ], $m ];
	}

	/** Record output of the given operand taints in a context. */
	private function output( int $line, array $tas, string $ctx, string $txt ): void {
		foreach ( $tas as $t ) {
			$un = [];
			foreach ( $t as $o => $s ) {
				if ( '#' !== $o[0] && ! array_intersect( $s, OUT_ESC ) ) {
					$un[] = $o;
				}
			}
			if ( $un ) {
				$this->o[] = [ $line, $ctx, array_slice( array_values( array_unique( $un ) ), 0, 4 ), $txt ];
			}
			$this->sink( 'Output (echo/print)', 'echo', $line, [ $t ], false, $ctx );
		}
	}

	/** echo / print / <?= : walk operands, tracking the HTML context built from the literal text before each one. */
	private function echoStmt( int $i, int $b ): void {
		$S    = $this->S;
		$ctx  = $this->htmlBefore[ $i ] ?? '';
		$line = $S[ $i ]->line;
		$e    = $this->stmtEnd( $i + 1, $b );
		for ( $j = $i + 1; $j < $e; $j++ ) {
			$u = $S[ $j ];
			if ( $u->is( T_CONSTANT_ENCAPSED_STRING ) ) {
				$ctx .= unq( $u->text );
				continue;
			}
			if ( $u->is( T_ENCAPSED_AND_WHITESPACE ) ) {
				$ctx .= $u->text;
				continue;
			}
			if ( '"' === $u->text || '.' === $u->text || ',' === $u->text || $u->is( [ T_START_HEREDOC, T_END_HEREDOC ] ) ) {
				continue;
			}
			if ( $u->is( [ T_CURLY_OPEN, T_DOLLAR_OPEN_CURLY_BRACES ] ) ) {
				$m  = $this->M[ $j ] ?? $j;
				$ot = $this->tx( $j + 1, $m );
				$this->output( $line, [ $ot ], out_context( $ctx ), text( array_slice( $S, $j, $m - $j + 1 ), 60 ) );
				$ctx .= 'x';
				$j    = $m;
				continue;
			}
			// one operand, possibly with a ternary / ?? / cast around it: take tokens up to the next top-level '.' or ','
			$k = $j;
			for ( ; $k < $e; $k++ ) {
				if ( isset( $this->M[ $k ] ) && $this->M[ $k ] > $k ) {
					$k = $this->M[ $k ];
					continue;
				}
				if ( '.' === $S[ $k ]->text || ',' === $S[ $k ]->text || '"' === $S[ $k ]->text ) {
					break;
				}
			}
			$ot = $this->tx( $j, $k );
			$this->output( $line, [ $ot ], out_context( $ctx ), text( array_slice( $S, $j, $k - $j ), 60 ) );
			$ctx .= 'x';
			$j    = $k - 1;
		}
	}

	private function assignTarget( int $i, int $b ): ?array {
		// Return [environment key, weak write, RHS start] for an assignment target.
		$S = $this->S;
		if ( $i > 0 && ( $S[ $i - 1 ]->is( [ T_OBJECT_OPERATOR, T_NULLSAFE_OBJECT_OPERATOR, T_DOUBLE_COLON ] ) || '$' === $S[ $i - 1 ]->text ) ) {
			return null;
		}
		$base = $S[ $i ]->text;
		$key  = $base;
		$weak = false;
		$j    = $i;
		while ( $j + 1 < $b ) {
			$n = $S[ $j + 1 ];
			if ( '[' === $n->text ) {
				$j    = $this->M[ $j + 1 ] ?? ( $j + 1 );
				$weak = true;
				continue;
			}
			if ( $n->is( T_OBJECT_OPERATOR ) && isset( $S[ $j + 2 ], $S[ $j + 3 ] ) && $S[ $j + 2 ]->is( T_STRING ) && '(' !== $S[ $j + 3 ]->text ) {
				if ( $j === $i && '$this' === $base ) {
					$key = '$this->' . $S[ $j + 2 ]->text;
				} else {
					$weak = true;
				}
				$j += 2;
				continue;
			}
			break;
		}
		$op = $S[ $j + 1 ] ?? null;
		if ( ! $op || ! in_array( $op->text, ASSIGN_OPS, true ) ) {
			return null;
		}
		return [ $key, $weak || '=' !== $op->text, $j + 2 ];
	}

	/** Snapshot local values, leaving unknown fragments explicit and expansion bounded. */
	private function pathExpr( int $a, int $b, bool $freeze = false ): array {
		$raw = expression_text( array_slice( $this->S, $a, $b - $a ) );
		if ( $a <= $this->pathBlockedUntil ) {
			return [ $raw ];
		}
		$out = [ '' ];
		$quoted = false;
		foreach ( array_slice( $this->S, $a, $b - $a ) as $t ) {
			if ( 34 === $t->id || $t->is( [ T_START_HEREDOC, T_END_HEREDOC ] ) ) {
				$quoted = ! $quoted;
			}
			$values = [ $t->text ];
			if ( ! $quoted && $t->is( T_VARIABLE ) ) {
				$known = $this->paths[ $t->text ] ?? null;
				if ( null !== $known ) {
					$values = array_map( fn( $v ) => '(' . $v . ')', $known );
				} elseif ( $freeze && ! array_key_exists( $t->text, $GLOBALS['P']['include_vars'] ?? [] ) ) {
					$values = [ '(null)' ]; // Unknown at assignment time; later writes cannot fill it in.
				}
			}
			$next = [];
			foreach ( $out as $prefix ) {
				foreach ( $values as $v ) {
					$s = $prefix . ( ! $quoted && preg_match( '/[\w$]$/', $prefix ) && preg_match( '/^[\w$\\\\]/', $v ) ? ' ' : '' ) . $v;
					if ( strlen( $s ) > 16384 || count( $next ) >= 16 ) {
						return [ 'null' ];
					}
					$next[] = $s;
				}
			}
			$out = array_values( array_unique( $next ) );
		}
		return $out;
	}

	private function pathAssign( int $i, string $key, int $r, int $end ): void {
		if ( ! $this->trackPaths || $i <= $this->pathBlockedUntil ) {
			return;
		}
		$base = $this->S[ $i ]->text;
		$op = $this->S[ $r - 1 ]->text;
		if ( $i > 0 && '$' === $this->S[ $i - 1 ]->text ) {
			$this->paths = array_fill_keys( array_keys( $this->paths ), [ 'null' ] );
			return;
		}
		if ( $r !== $i + 2 || ! in_array( $op, [ '=', '.=', '??=' ], true ) || ( isset( $this->S[ $r ] ) && '&' === $this->S[ $r ]->text ) ) {
			$this->paths[ $base ] = [ 'null' ];
			return;
		}
		$values = $this->pathExpr( $r, $end, true );
		$old = $this->paths[ $key ] ?? [ 'null' ];
		if ( '.=' === $op ) {
			$joined = [];
			foreach ( $old as $a ) {
				foreach ( $values as $b ) {
					if ( count( $joined ) >= 16 || strlen( $a ) + strlen( $b ) + 5 > 16384 ) {
						$joined = [ 'null' ];
						break 2;
					}
					$joined[] = '(' . $a . ').(' . $b . ')';
				}
			}
			$values = $joined;
		}
		if ( $this->depth > 0 || $i <= $this->conditionalUntil || '??=' === $op ) {
			$values = array_merge( $old, $values );
		}
		$values = array_values( array_unique( $values ) );
		$this->paths[ $key ] = count( $values ) <= 16 ? $values : [ 'null' ];
	}

	/** Unknown callees can take arguments by reference; stale paths must not become exact edges. */
	private function invalidatePathArgs( array $args ): void {
		if ( ! $this->trackPaths || ! $this->paths ) {
			return;
		}
		foreach ( $args as [ $a, $b ] ) {
			for ( $j = $a; $j < $b; $j++ ) {
				if ( $this->S[ $j ]->is( T_VARIABLE ) && isset( $this->paths[ $this->S[ $j ]->text ] ) ) {
					$this->paths[ $this->S[ $j ]->text ] = [ 'null' ];
				}
			}
		}
	}

	/** Skip named declarations; anonymous functions inherit only their PHP capture scope. */
	private function enterClosure( int $i, int $b ): int {
		$S = $this->S;
		$arrow = $S[ $i ]->is( T_FN );
		$j = $i + 1;
		if ( isset( $S[ $j ] ) && '&' === $S[ $j ]->text ) {
			$j++;
		}
		$named = ! $arrow && isset( $S[ $j ] ) && is_name( $S[ $j ] );
		if ( $named ) {
			$j++;
		}
		$open = $j;
		$close = $this->M[ $open ] ?? $open;
		$params = [];
		for ( $j = $open + 1; $j < $close; $j++ ) {
			if ( $S[ $j ]->is( T_VARIABLE ) ) {
				$params[] = $S[ $j ]->text;
			}
		}
		$env = $arrow ? $this->env : [];
		$body = $close + 1;
		for ( ; $body < $b; $body++ ) {
			if ( '{' === $S[ $body ]->text || $S[ $body ]->is( T_DOUBLE_ARROW ) || ';' === $S[ $body ]->text ) {
				break;
			}
			if ( $S[ $body ]->is( T_VARIABLE ) ) {
				$key = $S[ $body ]->text;
				$env[ $key ] = $this->env[ $key ] ?? [ 'V|' . $key => [] ];
				if ( '&' === $S[ $body - 1 ]->text ) {
					$this->paths[ $key ] = [ 'null' ];
				}
			}
		}
		$end = $arrow ? $this->stmtEnd( $body + 1, $b, true ) - 1 : ( $this->M[ $body ] ?? $body );
		if ( $named || $body >= $b || ';' === $S[ $body ]->text ) {
			return $end;
		}
		if ( ! ( $i > 0 && $S[ $i - 1 ]->is( T_STATIC ) ) ) {
			foreach ( $this->env as $key => $value ) {
				if ( '$this' === $key || str_starts_with( $key, '$this->' ) ) {
					$env[ $key ] = $value;
				}
			}
		}
		foreach ( $params as $key ) {
			$env[ $key ] = [ 'V|' . $key => [] ];
		}
		$this->closureScopes[] = [ $end, $this->env, $this->paths, $this->pathBlockedUntil, $this->conditionalUntil ];
		$this->env = $env;
		$this->paths = [];
		$this->pathBlockedUntil = $end;
		$this->conditionalUntil = -1;
		return $arrow ? $body : $body - 1;
	}

	private function conditionalEnd( int $i, int $body, int $b ): int {
		if ( ! isset( $this->S[ $body ] ) || ':' !== $this->S[ $body ]->text ) {
			return $this->M[ $body ] ?? $this->stmtEnd( $body, $b );
		}
		$kind = $this->S[ $i ]->id;
		$kind = in_array( $kind, [ T_ELSE, T_ELSEIF ], true ) ? T_IF : $kind;
		$ends = [ T_IF => T_ENDIF, T_WHILE => T_ENDWHILE, T_FOR => T_ENDFOR, T_FOREACH => T_ENDFOREACH, T_SWITCH => T_ENDSWITCH ];
		$end = $ends[ $kind ] ?? null;
		$depth = 1;
		for ( $j = $body + 1; $j < $b && null !== $end; $j++ ) {
			if ( $this->S[ $j ]->id === $kind ) {
				$next = ( $this->M[ $j + 1 ] ?? $j ) + 1;
				if ( isset( $this->S[ $next ] ) && ':' === $this->S[ $next ]->text ) {
					$depth++;
				}
			} elseif ( $this->S[ $j ]->id === $end && 0 === --$depth ) {
				return $j;
			}
		}
		return $b;
	}

	private function assign( string $key, array $t, bool $weak ): void {
		if ( $weak && isset( $this->env[ $key ] ) ) {
			self::merge( $this->env[ $key ], $t );
		} else {
			$this->env[ $key ] = $t;
		}
	}

	/** Analyse tokens [a, b) with the given parameter names. */
	public function run( int $a, int $b, array $params ): void {
		foreach ( array_values( $params ) as $idx => $p ) {
			$this->env[ $p ] = [ 'P|' . $idx => [] ];
			if ( isset( $this->bound[ $p ] ) ) {
				$this->env[ $p ][ 'Q|' . $this->bound[ $p ] . '[' . ltrim( $p, '$' ) . ']' ] = [];
			}
			if ( WP_API && '$request' === $p ) {
				$this->env[ $p ]['Q|REST[*]'] = [];
			}
		}
		$S = $this->S;
		for ( $i = $a; $i < $b; $i++ ) {
			while ( $this->closureScopes && $i > end( $this->closureScopes )[0] ) {
				[ , $this->env, $this->paths, $this->pathBlockedUntil, $this->conditionalUntil ] = array_pop( $this->closureScopes );
			}
			if ( isset( $this->skip[ $i ] ) ) {
				$i = $this->skip[ $i ];
				continue;
			}
			$t = $S[ $i ];
			$x = $t->text;
			if ( $t->is( [ T_FUNCTION, T_FN ] ) ) {
				$i = $this->enterClosure( $i, $b );
				continue;
			}
			if ( $this->trackPaths && $t->is( [ T_IF, T_ELSEIF, T_ELSE, T_FOR, T_FOREACH, T_WHILE, T_SWITCH, T_CATCH ] ) ) {
				$body = $i + 1;
				if ( isset( $S[ $body ] ) && '(' === $S[ $body ]->text ) {
					$body = ( $this->M[ $body ] ?? $body ) + 1;
				}
				$end = $this->conditionalEnd( $i, $body, $b );
				$this->conditionalUntil = max( $this->conditionalUntil, $end );
			}
			if ( $this->trackPaths && $i > $this->pathBlockedUntil ) {
				if ( $t->is( T_VARIABLE ) && $i > 0 && '$' === $S[ $i - 1 ]->text ) {
					$this->paths = array_fill_keys( array_keys( $this->paths ), [ 'null' ] );
				}
				if ( $t->is( [ T_UNSET, T_GLOBAL ] ) ) {
					$end = $this->stmtEnd( $i + 1, $b );
					for ( $j = $i + 1; $j < $end; $j++ ) {
						if ( $S[ $j ]->is( T_VARIABLE ) ) {
							$this->paths[ $S[ $j ]->text ] = [ 'null' ];
						}
					}
				}
				if ( '&' === $x && isset( $S[ $i + 1 ] ) && $S[ $i + 1 ]->is( T_VARIABLE ) ) {
					$this->paths[ $S[ $i + 1 ]->text ] = [ 'null' ];
				}
				if ( is_name( $t ) && 'extract' === short_name( $x ) && isset( $S[ $i + 1 ] ) && '(' === $S[ $i + 1 ]->text ) {
					$this->paths = array_fill_keys( array_keys( $this->paths ), [ 'null' ] );
				}
				if ( $t->is( T_VARIABLE ) && ( ( isset( $S[ $i - 1 ] ) && $S[ $i - 1 ]->is( [ T_INC, T_DEC ] ) ) || ( isset( $S[ $i + 1 ] ) && $S[ $i + 1 ]->is( [ T_INC, T_DEC ] ) ) ) ) {
					$this->paths[ $x ] = [ 'null' ];
				}
			}
			if ( '{' === $x || $t->is( [ T_CURLY_OPEN, T_DOLLAR_OPEN_CURLY_BRACES ] ) ) {
				$this->depth++;
				continue;
			}
			if ( '}' === $x ) {
				$this->depth--;
				continue;
			}
			if ( isset( $this->seen[ $i ] ) ) {
				continue;
			}
			if ( $t->is( [ T_INCLUDE, T_INCLUDE_ONCE, T_REQUIRE, T_REQUIRE_ONCE ] ) ) {
				$this->operand( $i, $b );
				continue;
			}
			if ( $t->is( T_RETURN ) ) {
				$returned = $this->tx( $i + 1, $this->stmtEnd( $i + 1, $b ) );
				if ( ! $this->closureScopes ) {
					self::merge( $this->ret, $returned );
				}
				continue;
			}
			if ( $t->is( [ T_ECHO, T_PRINT, T_OPEN_TAG_WITH_ECHO ] ) ) {
				$this->echoStmt( $i, $b );
				continue;
			}
			if ( $t->is( T_FOREACH ) && isset( $S[ $i + 1 ] ) && '(' === $S[ $i + 1 ]->text ) {
				$m  = $this->M[ $i + 1 ] ?? $i + 1;
				$as = $this->stmtEnd( $i + 2, $m );
				if ( $as < $m && $S[ $as ]->is( T_AS ) ) {
					$et = $this->tx( $i + 2, $as );
					for ( $k = $as + 1; $k < $m; $k++ ) {
						if ( $S[ $k ]->is( T_VARIABLE ) ) {
							$this->assign( $S[ $k ]->text, $et, true );
							if ( $this->trackPaths ) {
								$this->paths[ $S[ $k ]->text ] = [ 'null' ];
							}
						}
					}
				}
				continue;
			}
			if ( $t->is( T_VARIABLE ) ) {
				$tg = $this->assignTarget( $i, $b );
				if ( $tg ) {
					[ $key, $weak, $r ] = $tg;
					$e  = $this->stmtEnd( $r, $b, true );
					$rt = $this->tx( $r, $e );
					$this->pathAssign( $i, $key, $r, $e );
					$self = false;
					for ( $k = $r; $k < $e; $k++ ) {
						if ( $S[ $k ]->text === $key ) {
							$self = true;
							break;
						}
					}
					$this->assign( $key, $rt, $weak || ( $this->depth > 1 && ! $self ) );
					if ( in_array( $key, STORE_SUPERGLOBALS, true ) ) {
						$kind = strtolower( ltrim( $key, '$_' ) );
						$sk   = ( isset( $S[ $i + 1 ], $S[ $i + 2 ], $S[ $i + 3 ] ) && '[' === $S[ $i + 1 ]->text && ']' === $S[ $i + 3 ]->text ) ? ( $this->lit( [ $i + 2, $i + 3 ] ) ?? '*' ) : '*';
						$this->st[] = [ $kind, $sk, $t->line, 'w' ];
						$this->sink( 'Stored data write', $kind . ':' . $sk, $t->line, [ $rt ] );
					}
					continue;
				}
				$n = $S[ $i + 1 ] ?? null;
				if ( $n && $n->is( [ T_OBJECT_OPERATOR, T_NULLSAFE_OBJECT_OPERATOR, T_DOUBLE_COLON ] ) || ( $n && ( '[' === $n->text || '(' === $n->text ) ) ) {
					$this->varop( $i, $this->stmtEnd( $i, $b ) );
				}
				continue;
			}
			// [ $a, $b ] = … / list( $a, $b ) = …
			if ( ( '[' === $x || $t->is( T_LIST ) ) && ! ( $i > 0 && ( $S[ $i - 1 ]->is( T_VARIABLE ) || in_array( $S[ $i - 1 ]->text, [ ']', ')', '}' ], true ) ) ) ) {
				$o = '[' === $x ? $i : $i + 1;
				$m = $this->M[ $o ] ?? $o;
				if ( isset( $S[ $m + 1 ] ) && '=' === $S[ $m + 1 ]->text ) {
					$rt = $this->tx( $m + 2, $this->stmtEnd( $m + 2, $b, true ) );
					for ( $k = $o + 1; $k < $m; $k++ ) {
						if ( $S[ $k ]->is( T_VARIABLE ) ) {
							$this->assign( $S[ $k ]->text, $rt, true );
							if ( $this->trackPaths ) {
								$this->paths[ $S[ $k ]->text ] = [ 'null' ];
							}
						}
					}
				}
				continue;
			}
			if ( ( is_name( $t ) && isset( $S[ $i + 1 ] ) && ( '(' === $S[ $i + 1 ]->text || $S[ $i + 1 ]->is( T_DOUBLE_COLON ) ) && ! ( $i > 0 && $S[ $i - 1 ]->is( [ T_FUNCTION, T_NEW, T_OBJECT_OPERATOR, T_NULLSAFE_OBJECT_OPERATOR, T_DOUBLE_COLON ] ) ) )
				|| ( $t->is( T_STATIC ) && isset( $S[ $i + 1 ] ) && $S[ $i + 1 ]->is( T_DOUBLE_COLON ) ) ) {
				$this->operand( $i, $this->stmtEnd( $i, $b ) );
				continue;
			}
			if ( $t->is( [ T_IS_EQUAL, T_IS_NOT_EQUAL ] ) ) {
				$w = text( array_slice( $S, max( $a, $i - 4 ), 9 ), 120 );
				if ( preg_match( '/(hash|token|nonce|secret|signature|hmac|passw|activation_key|reset_key|api_key|auth_key|user_key|cookie|\bsig\b)/i', $w ) && ! preg_match( '/\b(null|false|true|0|\'\'|"")\s*\)?\s*$|^[^=]*[=!]=\s*(null|false|true|0|\'\'|"")\b/i', $w ) ) {
					$this->lc[] = [ $t->line, $w ];
				}
			}
		}
	}
}
$out = [];
$emit = static function ( array $record ) use ( &$out, $format ): void {
	if ( 'jsonl' === $format ) {
		fwrite( STDOUT, json_encode( $record, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_INVALID_UTF8_SUBSTITUTE | JSON_PARTIAL_OUTPUT_ON_ERROR ) . "\n" );
	} else {
		$out[] = $record;
	}
};
foreach ( $files as $path ) {
	$rel = substr( $path, strlen( $root ) + 1 );
	$src = file_get_contents( $path );
	try {
		$all = PhpToken::tokenize( $src );
	} catch ( Throwable $e ) {
		$emit( [ 'p' => $rel, 'err' => $e->getMessage() ] );
		continue;
	}
	$S          = [];  // significant tokens; source line numbers are retained
	$closeAfter = [];  // S index after which a PHP close tag ends the statement
	$htmlBefore = [];  // S index => inline HTML seen just before it (tail of the running buffer)
	$hbuf       = '';
	$hnew       = false;
	$docs = []; // end line of each docblock => [summary, first @since]
	$ns       = '';   // current namespace
	$uses     = [];   // alias (lower) => fully qualified class name
	$attrs    = [];   // attributes waiting for the next declaration
	$attrEnd  = -100;
	foreach ( $all as $t ) {
		if ( $t->is( T_CLOSE_TAG ) && $S ) {
			$closeAfter[ count( $S ) - 1 ] = 1;
		}
		if ( $t->is( T_INLINE_HTML ) ) {
			$hbuf = substr( $hbuf . $t->text, -600 );
			$hnew = true;
		}
		if ( $t->is( T_DOC_COMMENT ) ) {
			$sum = '';
			foreach ( preg_split( '/\R/', $t->text ) as $dl ) {
				$dl = trim( preg_replace( [ '#^\s*/?\*+/?#', '#\s*\*/\s*$#' ], '', $dl ) );
				if ( '' !== $dl && '/' !== $dl ) {
					if ( '@' !== $dl[0] ) {
						$sum = $dl;
					}
					break;
				}
			}
			$since  = preg_match( '/@since\s+([\w.\-]+)/', $t->text, $m ) ? $m[1] : '';
			$params = [];
			if ( preg_match_all( '/@param\s+([^\s$]+)\s+(?:&?\.\.\.)?&?(\$\w+)/', $t->text, $mm, PREG_SET_ORDER ) ) {
				foreach ( $mm as $x ) {
					$params[ $x[2] ] = $x[1];
				}
			}
			$ret = preg_match( '/@return\s+(\S+)/', $t->text, $m2 ) ? $m2[1] : '';
			$var = preg_match( '/@var\s+(\S+)/', $t->text, $m3 ) ? $m3[1] : '';
			$chg = [];
			if ( preg_match_all( '/@since\s+([\w.\-]+)[ \t]*([^\n]*)/', $t->text, $ms, PREG_SET_ORDER ) ) {
				foreach ( array_slice( $ms, 1 ) as $x ) {
					$chg[] = [ $x[1], substr( trim( preg_replace( '#\s*\*/\s*$#', '', $x[2] ) ), 0, 200 ) ];
				}
			}
			$docs[ $t->line + substr_count( $t->text, "\n" ) ] = [ ( strlen( $sum ) > 200 ? preg_replace( '/[\x80-\xBF]*[\xC0-\xFF]?$/', '', substr( $sum, 0, 200 ) ) . "…" : $sum ), $since, $params, $ret, $var, $chg ];
		}
		if ( ! $t->is( [ T_WHITESPACE, T_COMMENT, T_DOC_COMMENT, T_OPEN_TAG, T_CLOSE_TAG, T_INLINE_HTML ] ) ) {
			if ( $hnew ) {
				$htmlBefore[ count( $S ) ] = $hbuf;
				$hnew                      = false;
				if ( $t->is( [ T_ECHO, T_PRINT, T_OPEN_TAG_WITH_ECHO ] ) ) {
					$hbuf .= 'x';
				}
			}
			$S[] = $t;
		}
	}
	$doc_for = function ( int $line ) use ( &$docs ) {
		for ( $k = 1; $k <= 3; $k++ ) {
			if ( isset( $docs[ $line - $k ] ) ) {
				return $docs[ $line - $k ];
			}
		}
		return [ '', '', [], '', '', [] ];
	};
	$N       = count( $S );
	$M       = [];     // paired opening/closing token indices
	$stk     = [];
	foreach ( $S as $k => $u ) {
		if ( is_open( $u ) ) {
			$stk[] = $k;
		} elseif ( is_close( $u ) && $stk ) {
			$o       = array_pop( $stk );
			$M[ $o ] = $k;
			$M[ $k ] = $o;
		}
	}
	$clsRange = [];    // class token ranges excluded from the top-level flow walk
	$lines   = substr_count( $src, "\n" ) + 1;
	$classes = [];
	$funcs   = [];
	$top     = [];
	$scopes  = [];  // stack of [type, index, openDepth]
	$pending = null;
	$depth   = 0;
	$cls_now = function () use ( &$scopes ) {
		for ( $k = count( $scopes ) - 1; $k >= 0; $k-- ) {
			if ( 'class' === $scopes[ $k ][0] ) {
				return $scopes[ $k ][1];
			}
		}
		return null;
	};
	$owner = function & () use ( &$scopes, &$funcs, &$top ) {
		for ( $k = count( $scopes ) - 1; $k >= 0; $k-- ) {
			if ( 'func' === $scopes[ $k ][0] ) {
				return $funcs[ $scopes[ $k ][1] ]['f'];
			}
		}
		return $top;
	};
	$add = function ( string $key, array $row ) use ( $owner ) {
		$o           = &$owner();
		$o[ $key ][] = $row;
	};

	for ( $i = 0; $i < $N; $i++ ) {
		$t    = $S[ $i ];
		$prev = $i > 0 ? $S[ $i - 1 ] : null;
		$next = $i + 1 < $N ? $S[ $i + 1 ] : null;

		// ---- braces and scopes
		if ( '{' === $t->text || $t->is( [ T_CURLY_OPEN, T_DOLLAR_OPEN_CURLY_BRACES ] ) ) {
			$depth++;
			if ( $pending && '{' === $t->text ) {
				if ( 'func' === $pending[0] ) {
					$funcs[ $pending[1] ]['si'] = $i;
				} else {
					$clsRange[ $i ] = $M[ $i ] ?? $i;
				}
				$scopes[] = [ $pending[0], $pending[1], $depth ];
				$pending  = null;
			}
			continue;
		}
		if ( '}' === $t->text ) {
			if ( $scopes && end( $scopes )[2] === $depth ) {
				[ $type, $idx ] = array_pop( $scopes );
				if ( 'class' === $type ) {
					$classes[ $idx ][3] = $t->line;
				} else {
					$funcs[ $idx ]['e'] = $t->line;
				}
			}
			$depth--;
			continue;
		}
		if ( ';' === $t->text && $pending && 'func' === $pending[0] ) {
			$funcs[ $pending[1] ]['e'] = $t->line; // abstract / interface method
			$pending                    = null;
			continue;
		}

		// ---- namespace, imports and attributes
		if ( $t->is( T_NAMESPACE ) && $next && is_name( $next ) && ! $scopes ) {
			$ns = ltrim( $next->text, '\\' );
			continue;
		}
		if ( $t->is( T_USE ) && ! $scopes && $next && '(' !== $next->text ) {
			$toks = [];
			for ( $j = $i + 1; $j < $N && ';' !== $S[ $j ]->text; $j++ ) {
				$toks[] = $S[ $j ];
			}
			if ( $toks && ! $toks[0]->is( [ T_FUNCTION, T_CONST ] ) ) {
				$prefix = '';
				$items  = [ [] ];
				foreach ( $toks as $u ) {
					if ( '{' === $u->text ) {
						$prefix = rtrim( text( $items[0], 300 ), '\\' ) . '\\';
						$items  = [ [] ];
					} elseif ( ',' === $u->text ) {
						$items[] = [];
					} elseif ( '}' !== $u->text ) {
						$items[ count( $items ) - 1 ][] = $u;
					}
				}
				foreach ( $items as $it ) {
					$names = array_values( array_filter( $it, fn( $u ) => is_name( $u ) ) );
					if ( ! $names ) {
						continue;
					}
					$fq    = ltrim( $prefix . ltrim( $names[0]->text, '\\' ), '\\' );
					$alias = count( $names ) > 1 ? end( $names )->text : substr( $fq, (int) strrpos( '\\' . $fq, '\\' ) );
					$uses[ strtolower( ltrim( $alias, '\\' ) ) ] = $fq;
				}
			}
			$i = $j;
			continue;
		}
		if ( $t->is( T_ATTRIBUTE ) ) {
			$m2      = $M[ $i ] ?? $i;
			$attrs[] = text( array_slice( $S, $i + 1, $m2 - $i - 1 ), 2000 );
			$attrEnd = $m2;
			$i       = $m2;
			continue;
		}
		if ( $attrs && $i - $attrEnd > 8 ) {
			$attrs = [];
		}

		// ---- class-like declarations
		if ( $t->is( [ T_CLASS, T_INTERFACE, T_TRAIT, T_ENUM ] ) && $next && is_name( $next )
			&& ! ( $prev && $prev->is( [ T_DOUBLE_COLON, T_NEW ] ) ) ) {
			$ext  = '';
			$impl = [];
			for ( $j = $i + 2; $j < $N && '{' !== $S[ $j ]->text; $j++ ) {
				if ( $S[ $j ]->is( T_EXTENDS ) && isset( $S[ $j + 1 ] ) ) {
					$ext = ltrim( $S[ $j + 1 ]->text, '\\' );
				}
				if ( $S[ $j ]->is( T_IMPLEMENTS ) ) {
					for ( $k = $j + 1; $k < $N && '{' !== $S[ $k ]->text; $k++ ) {
						if ( is_name( $S[ $k ] ) ) {
							$impl[] = ltrim( $S[ $k ]->text, '\\' );
						}
					}
				}
			}
			$kind      = strtolower( substr( token_name( $t->id ), 2 ) );
			$cd = $t->line;
			for ( $b = $i - 1; $b >= 0 && $S[ $b ]->is( [ T_FINAL, T_ABSTRACT, T_READONLY ] ); $b-- ) {
				$cd = $S[ $b ]->line;
			}
			$cdoc      = $doc_for( $cd );
			$classes[] = [ $kind, $next->text, $t->line, 0, $ext, $impl, [], [ $cdoc[0], $cdoc[1] ], [], $attrs, ( '' !== $ns ? $ns . '\\' : '' ) . $next->text ];
			$attrs     = [];
			$pending   = [ 'class', count( $classes ) - 1 ];
			$i++;
			continue;
		}
		// trait use inside a class body (not a closure's use, not a namespace import)
		if ( $t->is( T_USE ) && $scopes && 'class' === end( $scopes )[0] ) {
			for ( $j = $i + 1; $j < $N && ! in_array( $S[ $j ]->text, [ ';', '{' ], true ); $j++ ) {
				if ( is_name( $S[ $j ] ) ) {
					$classes[ end( $scopes )[1] ][6][] = ltrim( $S[ $j ]->text, '\\' );
				}
			}
			continue;
		}

		// ---- function declarations
		if ( $t->is( T_FUNCTION ) ) {
			$j = $i + 1;
			if ( $j < $N && '&' === $S[ $j ]->text ) {
				$j++;
			}
			if ( $j < $N && preg_match( '/^[A-Za-z_]\w*$/', $S[ $j ]->text ) && isset( $S[ $j + 1 ] ) && '(' === $S[ $j + 1 ]->text ) {
				$c       = $cls_now();
				$inClass = $scopes && 'class' === end( $scopes )[0];
				// The docblock may sit above modifiers (public static …), so look up from the first modifier.
				$dl  = $t->line;
				$vis = [];
				for ( $b = $i - 1; $b >= 0 && $S[ $b ]->is( [ T_PUBLIC, T_PROTECTED, T_PRIVATE, T_STATIC, T_FINAL, T_ABSTRACT, T_READONLY ] ); $b-- ) {
					$dl    = $S[ $b ]->line;
					$vis[] = strtolower( $S[ $b ]->text );
				}
				[ $dsum, $dsince, $dparams, $dret, , $dchg ] = $doc_for( $dl );
				[ $sig, $close ] = call_args( $S, $j + 1 );
				$pt = [];
				$pn = [];
				$pa = [];   // parameters bound to request data by an attribute: #[MapQueryParameter], #[FromBody] ...
				foreach ( $sig as $arg ) {
					if ( $arg && $arg[0]->is( T_ATTRIBUTE ) && '' !== PARAM_ATTR_RX ) {
						$atxt = text( $arg, 200 );
						foreach ( $arg as $u ) {
							if ( $u->is( T_VARIABLE ) ) {
								if ( preg_match( '/' . PARAM_ATTR_RX . '/i', $atxt, $pm ) ) {
									$pa[ $u->text ] = $pm[1] ?? $pm[0];
								}
								break;
							}
						}
					}
					foreach ( $arg as $u ) {
						if ( $u->is( T_VARIABLE ) ) {
							$pn[] = $u->text;
							break;
						}
					}
					$type = '';
					foreach ( $arg as $u ) {
						if ( $u->is( T_VARIABLE ) ) {
							$pt[ $u->text ] = $type ?: ( $dparams[ $u->text ] ?? '' );
							break;
						}
						if ( is_name( $u ) && '' === $type ) {
							$type = ltrim( $u->text, '\\' );
						}
					}
				}
				foreach ( $dparams as $pv => $ptype ) {
					if ( empty( $pt[ $pv ] ) ) {
						$pt[ $pv ] = $ptype;
					}
				}
				$rt = '';
				if ( isset( $S[ $close + 1 ] ) && ':' === $S[ $close + 1 ]->text ) {
					for ( $k = $close + 2; $k < $N && ! in_array( $S[ $k ]->text, [ '{', ';' ], true ); $k++ ) {
						if ( is_name( $S[ $k ] ) || $S[ $k ]->is( T_STATIC ) ) {
							$rt = ltrim( $S[ $k ]->text, '\\' );
							break;
						}
					}
				}
				$funcs[] = [ 'n' => $S[ $j ]->text, 'c' => $inClass ? $classes[ $c ][1] : '', 'l' => $t->line, 'e' => 0, 'd' => $dsum, 'v' => $dsince, 'pt' => (object) array_filter( $pt ), 'rt' => $rt ?: $dret, 'pn' => $pn, 'ch' => $dchg, 'f' => [], 'vis' => implode( ' ', array_reverse( $vis ) ), 'at' => $attrs, 'pa' => $pa ];
				$attrs   = [];
				$pending = [ 'func', count( $funcs ) - 1 ];
				$i       = $j;
			}
			continue; // closures stay part of the enclosing function
		}

		// ---- language constructs
		if ( $t->is( T_EVAL ) ) {
			$add( 'k', [ 'Code execution', 'eval', $t->line, text( array_slice( $S, $i, 12 ), 140 ) ] );
			continue;
		}
		if ( 96 === $t->id ) { // the backtick operator itself, not a backtick inside a string
			$add( 'k', [ 'Command execution', 'backtick', $t->line, '`…`' ] );
			continue;
		}
		if ( $t->is( [ T_INCLUDE, T_INCLUDE_ONCE, T_REQUIRE, T_REQUIRE_ONCE ] ) ) {
			$end = include_end( $S, $M, $closeAfter, $i + 1, $N );
			$expr = array_slice( $S, $i + 1, $end - $i - 1 );
			$dyn = include_dynamic( $expr );
			$add( 'inc', [ expression_text( $expr ), $t->line, $dyn, $i ] );
			if ( $dyn ) {
				$add( 'k', [ 'Dynamic include', strtolower( $t->text ), $t->line, $t->text . ' ' . text( $expr, 130 ) ] );
			}
			continue;
		}
		if ( $t->is( [ T_ECHO, T_PRINT, T_OPEN_TAG_WITH_ECHO ] ) ) {
			$expr = [];
			for ( $j = $i + 1; $j < $N && ';' !== $S[ $j ]->text && ! $S[ $j ]->is( T_CLOSE_TAG ); $j++ ) {
				$expr[] = $S[ $j ];
			}
			if ( array_filter( $expr, fn( $u ) => in_array( $u->text, SUPERGLOBALS, true ) ) ) {
				$add( 'k', [ 'Direct output of request data', 'echo', $t->line, 'echo ' . text( $expr, 130 ) ] );
			}
			continue;
		}

		// ---- property declarations (class body, outside methods)
		if ( $t->is( T_VARIABLE ) && $scopes && 'class' === end( $scopes )[0] && ( ! $pending || 'func' !== $pending[0] ) ) {
			$ptype = ( $prev && is_name( $prev ) ) ? ltrim( $prev->text, '\\' ) : $doc_for( $t->line )[4];
			if ( '' === $ptype && $prev && $prev->is( [ T_PUBLIC, T_PROTECTED, T_PRIVATE, T_STATIC, T_VAR, T_READONLY ] ) ) {
				for ( $b = $i - 1; $b >= 0 && $S[ $b ]->is( [ T_PUBLIC, T_PROTECTED, T_PRIVATE, T_STATIC, T_VAR, T_READONLY ] ); $b-- ) {
					$ptype = $doc_for( $S[ $b ]->line )[4];
				}
			}
			if ( '' !== $ptype ) {
				$classes[ end( $scopes )[1] ][8][ substr( $t->text, 1 ) ] = $ptype;
			}
		}
		// ---- assignments: $x = new X / foo() / X::m() / $this->m() / $y->m();  $this->prop = …
		if ( $t->is( T_VARIABLE ) ) {
			$lhs = null;
			$r   = 0;
			if ( $next && '=' === $next->text ) {
				$lhs = $t->text;
				$r   = $i + 2;
			} elseif ( '$this' === $t->text && $next && $next->is( T_OBJECT_OPERATOR ) && isset( $S[ $i + 3 ] ) && $S[ $i + 2 ]->is( T_STRING ) && '=' === $S[ $i + 3 ]->text ) {
				$lhs = '$this->' . $S[ $i + 2 ]->text;
				$r   = $i + 4;
			}
			if ( null !== $lhs && isset( $S[ $r + 1 ] ) ) {
				$a = $S[ $r ];
				$b = $S[ $r + 1 ];
				$c = $S[ $r + 2 ] ?? null;
				$d = $S[ $r + 3 ] ?? null;
				if ( $a->is( T_NEW ) && is_name( $b ) ) {
					$add( 'as', [ $lhs, 'new', ltrim( $b->text, '\\' ), '', $t->line ] );
				} elseif ( is_name( $a ) && '(' === $b->text ) {
					$add( 'as', [ $lhs, 'call', ltrim( $a->text, '\\' ), '', $t->line ] );
				} elseif ( ( is_name( $a ) || $a->is( T_STATIC ) ) && $b->is( T_DOUBLE_COLON ) && $c && $d && '(' === $d->text ) {
					$add( 'as', [ $lhs, 'static', ltrim( $a->text, '\\' ), $c->text, $t->line ] );
				} elseif ( $a->is( T_VARIABLE ) && $b->is( T_OBJECT_OPERATOR ) && $c && $d && '(' === $d->text ) {
					$add( 'as', [ $lhs, 'vm', $a->text, $c->text, $t->line ] );
				} elseif ( $a->is( T_VARIABLE ) && ( ! $c || ';' === $b->text ) ) {
					$add( 'as', [ $lhs, 'var', $a->text, '', $t->line ] );
				}
			}
		}
		// ---- input sources
		if ( $t->is( T_VARIABLE ) ) {
			if ( in_array( $t->text, SUPERGLOBALS, true ) ) {
				$key = ( $next && '[' === $next->text && isset( $S[ $i + 2 ] ) && $S[ $i + 2 ]->is( T_CONSTANT_ENCAPSED_STRING ) ) ? unq( $S[ $i + 2 ]->text ) : '';
				$add( 'src', [ $t->text, $key, $t->line ] );
			} elseif ( WP_API && '$request' === $t->text && $next ) {
				if ( '[' === $next->text && isset( $S[ $i + 2 ] ) && $S[ $i + 2 ]->is( T_CONSTANT_ENCAPSED_STRING ) ) {
					$add( 'src', [ 'REST $request', unq( $S[ $i + 2 ]->text ), $t->line ] );
				} elseif ( $next->is( T_OBJECT_OPERATOR ) && isset( $S[ $i + 2 ] ) && in_array( strtolower( $S[ $i + 2 ]->text ), REST_PARAM_METHODS, true ) ) {
					$k = ( isset( $S[ $i + 4 ] ) && $S[ $i + 4 ]->is( T_CONSTANT_ENCAPSED_STRING ) ) ? unq( $S[ $i + 4 ]->text ) : '';
					$add( 'src', [ 'REST $request', $S[ $i + 2 ]->text . '(' . $k . ')', $t->line ] );
				}
			} elseif ( $next && '(' === $next->text && ! ( $prev && $prev->is( [ T_OBJECT_OPERATOR, T_NULLSAFE_OBJECT_OPERATOR, T_DOUBLE_COLON, T_NEW ] ) ) ) {
				$add( 'k', [ 'Dynamic call', 'variable function', $t->line, text( array_slice( $S, $i, 8 ), 100 ) ] );
			}
			if ( $prev && '$' === $prev->text ) {
				$add( 'k', [ 'Variable extraction', 'variable variable', $t->line, '$' . $t->text ] );
			}
			continue;
		}
		if ( $t->is( T_CONSTANT_ENCAPSED_STRING ) ) {
			$s = unq( $t->text );
			if ( 'php://input' === $s ) {
				$add( 'src', [ 'php://input', '', $t->line ] );
			} elseif ( preg_match( '/^[A-Za-z_][\w\\\\]*(::[A-Za-z_]\w*)?$/', $s ) && strlen( $s ) >= 4
				&& ! ( $prev && '(' === $prev->text && $i >= 2 && in_array( strtolower( $S[ $i - 2 ]->text ), NOT_CALLBACK_ARG, true ) ) ) {
				$add( 'str', [ $s, $t->line ] );
			}
			// [ $this, 'method' ] / array( $this, 'method' )
			if ( $prev && ',' === $prev->text && $i >= 2 && '$this' === $S[ $i - 2 ]->text && $i >= 3 && ( '[' === $S[ $i - 3 ]->text || '(' === $S[ $i - 3 ]->text ) ) {
				$add( 'tm', [ $s, $t->line ] );
			}
			continue;
		}

		// ---- calls
		if ( ! ( is_name( $t ) || $t->is( [ T_STATIC ] ) ) ) {
			continue;
		}
		if ( $prev && $prev->is( T_NEW ) ) {
			$add( 'n', [ ltrim( $t->text, '\\' ), $t->line ] );
			if ( isset( NEW_SINKS[ short_name( $t->text ) ] ) ) {
				[ $a ] = ( $next && '(' === $next->text ) ? call_args( $S, $i + 1 ) : [ [] ];
				$add( 'k', [ NEW_SINKS[ short_name( $t->text ) ], 'new ' . ltrim( $t->text, '\\' ), $t->line, 'new ' . ltrim( $t->text, '\\' ) . '(' . args_text( $a, 110 ) . ')' ] );
			}
			continue;
		}
		if ( ! $next || '(' !== $next->text ) {
			continue;
		}
		$name = ltrim( $t->text, '\\' );
		$ln   = strtolower( $name );
		if ( $prev && $prev->is( [ T_FUNCTION, T_FN ] ) ) {
			continue;
		}
		if ( $prev && $prev->is( [ T_OBJECT_OPERATOR, T_NULLSAFE_OBJECT_OPERATOR ] ) ) {
			$recv = $i >= 2 ? $S[ $i - 2 ]->text : '?';
			$rs   = [ '?' ];
			$r0   = $S[ $i - 2 ] ?? null;
			if ( $r0 && $r0->is( T_VARIABLE ) ) {
				$rs = [ 'v', $r0->text ];
			} elseif ( $r0 && $r0->is( T_STRING ) ) {
				$props = [];
				for ( $j = $i - 2; $j >= 2 && count( $props ) < 6; $j -= 2 ) {
					if ( ! $S[ $j ]->is( T_STRING ) || ! $S[ $j - 1 ]->is( [ T_OBJECT_OPERATOR, T_NULLSAFE_OBJECT_OPERATOR ] ) ) {
						break;
					}
					array_unshift( $props, $S[ $j ]->text );
					if ( $S[ $j - 2 ]->is( T_VARIABLE ) ) {
						$base = $S[ $j - 2 ]->text;
						$rs = '$this' === $base && 1 === count( $props ) ? [ 'p', $props[0] ] : [ 'chain', [ 'v', $base ], $props ];
						$recv = $base . '->' . implode( '->', $props );
						break;
					}
				}
			} elseif ( $r0 && ')' === $r0->text ) {
				$dd = 0;
				for ( $j = $i - 2; $j >= 0; $j-- ) {
					if ( is_close( $S[ $j ] ) ) {
						$dd++;
					} elseif ( is_open( $S[ $j ] ) ) {
						$dd--;
						if ( 0 === $dd ) {
							break;
						}
					}
				}
				$fnT = $S[ $j - 1 ] ?? null;
				$bef = $S[ $j - 2 ] ?? null;
				if ( $fnT && is_name( $fnT ) ) {
					if ( $bef && $bef->is( T_DOUBLE_COLON ) ) {
						$rs = [ 's', ltrim( $S[ $j - 3 ]->text, '\\' ), $fnT->text ];
					} elseif ( $bef && $bef->is( [ T_OBJECT_OPERATOR, T_NULLSAFE_OBJECT_OPERATOR ] ) && isset( $S[ $j - 3 ] ) && $S[ $j - 3 ]->is( T_VARIABLE ) ) {
						$rs = [ 'vm', $S[ $j - 3 ]->text, $fnT->text ];
					} elseif ( $bef && $bef->is( T_NEW ) ) {
						$rs = [ 'n', ltrim( $fnT->text, '\\' ) ];
					} elseif ( ! $bef || ! $bef->is( [ T_OBJECT_OPERATOR, T_NULLSAFE_OBJECT_OPERATOR ] ) ) {
						$rs = [ 'c', ltrim( $fnT->text, '\\' ) ];
					}
				}
			}
			// receiver as written, for receiver-based rules: $this->input, $request->query, Factory::getApplication()->input
			$rt = [];
			for ( $j = $i - 2, $dd = 0; $j >= 0 && count( $rt ) < 40; $j-- ) {
				$u = $S[ $j ];
				if ( is_close( $u ) ) {
					$dd++;
				} elseif ( is_open( $u ) ) {
					if ( 0 === $dd ) {
						break;
					}
					$dd--;
				} elseif ( 0 === $dd && ! ( $u->is( [ T_VARIABLE, T_STRING, T_OBJECT_OPERATOR, T_NULLSAFE_OBJECT_OPERATOR, T_DOUBLE_COLON, T_STATIC ] ) || is_name( $u ) ) ) {
					break;
				}
				array_unshift( $rt, $u );
			}
			$rtext = text( $rt, 120 );
			$shownReceiver = in_array( $rs[0], [ 'v', 'p', 'chain' ], true ) ? $recv : $rtext;
			$add( 'm', [ $name, $recv, $t->line, $rs, $shownReceiver . $prev->text . $name . '()' ] );
			[ $a ] = call_args( $S, $i + 1 );
			if ( isset( SINK_METHODS[ $ln ] ) ) {
				[ $cat, $need ] = SINK_METHODS[ $ln ];
				if ( rx_ok( $need, strtolower( $rtext ) ) ) {
					$add( 'k', [ $cat, '->' . $name, $t->line, $rtext . '->' . $name . '(' . args_text( $a, 110 ) . ')' ] );
				}
			}
			if ( is_guard( $ln, true ) ) {
				$add( 'g', [ '->' . $name, args_text( $a, 90 ), $t->line ] );
			}
			$rq = request_rule( $rtext, $ln );
			if ( $rq ) {
				$add( 'src', [ $rq[0], ( isset( $a[0] ) && 1 === count( $a[0] ) && $a[0][0]->is( T_CONSTANT_ENCAPSED_STRING ) ) ? unq( $a[0][0]->text ) : $name . '()', $t->line ] );
			}
			if ( isset( HOOK_FIRE_METHODS[ $ln ] ) && rx_ok( HOOK_FIRE_METHODS[ $ln ][3] ?? '', strtolower( $rtext ) ) ) {
				[ $hk, $hi ] = HOOK_FIRE_METHODS[ $ln ];
				$hsuf        = HOOK_FIRE_METHODS[ $ln ][2] ?? '';
				if ( ! isset( $a[ $hi ] ) && isset( $a[0][0], $a[0][1] ) && $a[0][0]->is( T_NEW ) && is_name( $a[0][1] ) ) {
					$a[ $hi ] = [ new PhpToken( T_CONSTANT_ENCAPSED_STRING, "'" . substr( $a[0][1]->text, (int) strrpos( '\\' . $a[0][1]->text, '\\' ) ) . "'" ) ];
				}
				if ( isset( $a[ $hi ] ) ) {
					[ $hn, $dyn ]      = hook_name( $a[ $hi ] );
					[ $hsum, $hsince ] = $doc_for( $t->line );
					$add( 'hf', [ $hn . $hsuf, $hk, $t->line, $dyn, $hsum, $hsince ] );
				}
			}
			continue;
		}
		if ( $prev && $prev->is( T_DOUBLE_COLON ) ) {
			$add( 's', [ ltrim( $S[ $i - 2 ]->text, '\\' ), $name, $t->line ] );
			$sn    = short_name( $S[ $i - 2 ]->text . '::' . $name );
			[ $a ] = call_args( $S, $i + 1 );
			if ( is_guard( $sn, false ) ) {
				$add( 'g', [ ltrim( $S[ $i - 2 ]->text, '\\' ) . '::' . $name, args_text( $a, 90 ), $t->line ] );
			}
			$cat = sink_category( $sn, fn( $k ) => isset( $a[ $k ] ) ? text( $a[ $k ], 200 ) : '' );
			if ( null !== $cat ) {
				$add( 'k', [ $cat, ltrim( $S[ $i - 2 ]->text, '\\' ) . '::' . $name, $t->line, ltrim( $S[ $i - 2 ]->text, '\\' ) . '::' . $name . '(' . args_text( $a, 110 ) . ')' ] );
			}
			continue;
		}
		if ( $t->is( T_STATIC ) ) {
			continue;
		}
		if ( in_array( $ln, [ 'array', 'list', 'isset', 'empty', 'unset', 'exit', 'die', 'function', 'fn' ], true ) ) {
			continue;
		}
		$add( 'c', [ $name, $t->line ] );
		[ $args ] = call_args( $S, $i + 1 );

		$ln = short_name( $name );
		if ( is_guard( $ln, false ) ) {
			$add( 'g', [ $ln, args_text( $args, 90 ), $t->line ] );
		}
		if ( isset( REQUEST_FUNCS[ $ln ] ) ) {
			$rf = REQUEST_FUNCS[ $ln ];
			$add( 'src', [ is_array( $rf ) ? ( $rf['label'] ?? $ln ) : $rf, ( isset( $args[0] ) && 1 === count( $args[0] ) && $args[0][0]->is( T_CONSTANT_ENCAPSED_STRING ) ) ? unq( $args[0][0]->text ) : '', $t->line ] );
		}
		$cat = sink_category( $ln, fn( $k ) => isset( $args[ $k ] ) ? text( $args[ $k ], 200 ) : '' );
		if ( null !== $cat && ! ( 'parse_str' === $ln && count( $args ) > 1 ) ) {
			$add( 'k', [ $cat, $name, $t->line, $name . '(' . args_text( $args, 120 ) . ')' ] );
		}
		if ( isset( HOOK_FIRE[ $ln ] ) && $args ) {
			[ $hn, $dyn ]      = hook_name( $args[0] );
			[ $hsum, $hsince ] = $doc_for( $t->line );
			$add( 'hf', [ $hn, HOOK_FIRE[ $ln ], $t->line, $dyn, $hsum, $hsince ] );
		} elseif ( isset( HOOK_ADD[ $ln ] ) && count( $args ) >= 2 ) {
			[ $hn, $dyn ] = hook_name( $args[0] );
			$pri          = isset( $args[2] ) ? text( $args[2], 20 ) : '10';
			$add( 'ha', [ $hn, callback( $args[1] ), $t->line, $pri, HOOK_ADD[ $ln ], $dyn ] );
		} elseif ( ! WP_API ) {
			continue;
		} elseif ( in_array( $ln, [ 'wp_interactivity_state', 'wp_interactivity_config', 'wp_interactivity_data_wp_context' ], true ) && $args ) {
			$add( 'ist', [ $ln, hook_name( $args[0] )[0], $t->line ] );
		} elseif ( 'add_shortcode' === $ln && count( $args ) >= 2 ) {
			$add( 'sc', [ hook_name( $args[0] )[0], callback( $args[1] ), $t->line ] );
		} elseif ( 'register_rest_route' === $ln && count( $args ) >= 2 ) {
			$full = isset( $args[2] ) ? text( $args[2], 100000 ) : '';
			$add( 'rr', [ text( $args[0], 80 ), text( $args[1], 160 ), $t->line, isset( $args[2] ) ? rest_endpoints( $args[2] ) : [], isset( $args[2] ) ? text( $args[2], 60 ) : '',
				preg_match( "/'allow_batch'\s*=>\s*(\\\$this->allow_batch|(?:array\s*\(|\[)\s*'v1'\s*=>\s*true)/", $full, $bm ) ? $bm[1] : '', preg_match( "/'schema'\s*=>\s*(?:array\s*\(|\[)\s*\$this\s*,\s*'(\w+)'/", $full, $sm ) ? $sm[1] : '' ] );
		} elseif ( ( 'wp_schedule_event' === $ln && count( $args ) >= 3 ) || ( 'wp_schedule_single_event' === $ln && count( $args ) >= 2 ) ) {
			$add( 'cron', [ hook_name( $args[ 'wp_schedule_event' === $ln ? 2 : 1 ] )[0], $t->line ] );
		}
	}
	$putFlow = function ( array &$f, Flow $w ) {
		foreach ( $f['inc'] ?? [] as $k => $inc ) {
			$paths = $w->includePaths[ $inc[3] ] ?? [ $inc[0] ];
			$f['inc'][ $k ] = array_slice( $inc, 0, 3 );
			if ( $paths !== [ $inc[0] ] ) {
				$f['inc'][ $k ][] = [ 'paths' => $paths ];
			}
		}
		foreach ( [ 'fl' => $w->fl, 'ca' => $w->ca, 'o' => $w->o, 'st' => $w->st, 'lc' => $w->lc ] as $k => $v ) {
			if ( $v ) {
				$f[ $k ] = $v;
			}
		}
		foreach ( $w->src as $row ) {
			$f['src'][] = $row;
		}
		$r = Flow::enc( $w->ret );
		if ( $r ) {
			$f['ret'] = $r;
		}
	};
	$skip = $clsRange;
	foreach ( $funcs as &$fn ) {
		if ( isset( $fn['si'] ) ) {
			$skip[ $fn['si'] ] = $M[ $fn['si'] ] ?? $fn['si'];
			$w = new Flow( $S, $M, $closeAfter, $htmlBefore, ! empty( $fn['f']['inc'] ) );
			$w->bound = $fn['pa'];
			$w->run( $fn['si'] + 1, $M[ $fn['si'] ] ?? $fn['si'], $fn['pn'] );
			$putFlow( $fn['f'], $w );
		}
		unset( $fn['si'] );
	}
	unset( $fn );
	$w       = new Flow( $S, $M, $closeAfter, $htmlBefore, ! empty( $top['inc'] ) );
	$w->skip = $skip;
	$w->run( 0, $N, [] );
	$putFlow( $top, $w );
	foreach ( $funcs as &$fn ) {
		if ( ! $fn['e'] ) {
			$fn['e'] = $fn['l'];
		}
	}
	unset( $fn );
	foreach ( $funcs as &$fn ) {
		$fn['f'] = (object) $fn['f'];
	}
	unset( $fn );
	foreach ( $classes as &$cl ) {
		$cl[8] = (object) $cl[8];
	}
	unset( $cl );
	$emit( [ 'p' => $rel, 'n' => $lines, 'cl' => $classes, 'fn' => $funcs, 'top' => (object) $top, 'ns' => $ns, 'use' => (object) $uses ] );
}
if ( 'json' === $format ) {
	echo json_encode( $out, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_INVALID_UTF8_SUBSTITUTE | JSON_PARTIAL_OUTPUT_ON_ERROR );
}
