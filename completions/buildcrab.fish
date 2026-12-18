# Print an optspec for argparse to handle cmd's options that are independent of any subcommand.
function __fish_buildcrab_global_optspecs
    string join \n h/help V/version
end

function __fish_buildcrab_needs_command
    # Figure out if the current invocation already has a command.
    set -l cmd (commandline -opc)
    set -e cmd[1]
    argparse -s (__fish_buildcrab_global_optspecs) -- $cmd 2>/dev/null
    or return
    if set -q argv[1]
        # Also print the command, so this can be used to figure out what it is.
        echo $argv[1]
        return 1
    end
    return 0
end

function __fish_buildcrab_using_subcommand
    set -l cmd (__fish_buildcrab_needs_command)
    test -z "$cmd"
    and return 1
    contains -- $cmd[1] $argv
end

complete -c buildcrab -n "__fish_buildcrab_needs_command" -s h -l help -d 'Print help'
complete -c buildcrab -n "__fish_buildcrab_needs_command" -s V -l version -d 'Print version'
complete -c buildcrab -n "__fish_buildcrab_needs_command" -f -a "info" -d 'Print the engine version and supported recipe formats'
complete -c buildcrab -n "__fish_buildcrab_using_subcommand info" -s h -l help -d 'Print help'
