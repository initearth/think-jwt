<?php

declare(strict_types=1);

namespace Initearth\ThinkJwt\adapter\think\command;

use Random\RandomException;
use think\console\Command;
use think\console\Input;
use think\console\Output;

final class JwtSecretGenerate extends Command
{
    protected function configure(): void
    {
        $this->setName('jwt:secret')
            ->setDescription('Generate a base64url-encoded 32-byte secret for HS256.');
    }

    protected function execute(Input $input, Output $output): int
    {
        try {
            $secret = rtrim(strtr(base64_encode(random_bytes(32)), '+/', '-_'), '=');
        } catch (RandomException $e) {
            $output->writeln('<error>Unable to generate secret: ' . $e->getMessage() . '</error>');

            return 1;
        }

        $output->writeln($secret);

        return 0;
    }
}
