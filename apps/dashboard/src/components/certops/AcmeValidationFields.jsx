import {
  FormControl,
  FormErrorMessage,
  FormHelperText,
  FormLabel,
  Input,
  Select,
  SimpleGrid,
  VStack,
} from '@chakra-ui/react';
import { DNS_01, HTTP_01, hasWildcardConflict } from './acmeChallenge.js';

/**
 * How the certificate authority checks the domain: DNS-01 with an agent-local
 * DNS provider, or HTTP-01 with an agent-local webroot.
 */
export default function AcmeValidationFields({
  value,
  onChange,
  names = [],
  allowHttp01 = true,
  isRequired = false,
  labelSize = 'sm',
}) {
  const http01 = allowHttp01 && value.challenge === HTTP_01;
  const wildcardConflict = http01 && hasWildcardConflict(value, names);
  const input = (label, name, placeholder, helper) => (
    <FormControl isRequired={isRequired}>
      <FormLabel fontSize={labelSize}>{label}</FormLabel>
      <Input
        size='sm'
        value={value[name]}
        onChange={event => onChange({ ...value, [name]: event.target.value })}
        placeholder={placeholder}
        autoComplete='off'
      />
      {helper ? <FormHelperText>{helper}</FormHelperText> : null}
    </FormControl>
  );

  return (
    <VStack align='stretch' spacing={3}>
      {allowHttp01 ? (
        <FormControl isInvalid={wildcardConflict}>
          <FormLabel fontSize={labelSize}>Domain validation</FormLabel>
          <Select
            size='sm'
            value={value.challenge}
            onChange={event =>
              onChange({ ...value, challenge: event.target.value })
            }
          >
            <option value={DNS_01}>DNS-01 (DNS record)</option>
            <option value={HTTP_01}>HTTP-01 (file on your web server)</option>
          </Select>
          {wildcardConflict ? (
            <FormErrorMessage>
              HTTP-01 cannot validate wildcard names. Use DNS-01 for this
              certificate.
            </FormErrorMessage>
          ) : (
            <FormHelperText>
              {http01
                ? 'For a Linux agent with Certbot. The certificate authority must reach every name on port 80.'
                : 'Works for every name, including wildcards.'}
            </FormHelperText>
          )}
        </FormControl>
      ) : null}
      {http01 ? (
        input(
          'Webroot name',
          'webrootRef',
          'e.g. site',
          "The name in the agent's acmeWebroots setting, not a path."
        )
      ) : (
        <SimpleGrid columns={{ base: 1, sm: 2 }} spacing={3}>
          {input('DNS provider', 'dnsProvider', 'e.g. cloudflare')}
          {input(
            'DNS zone',
            'dnsZone',
            'e.g. example.com',
            'The zone where the agent creates the validation record.'
          )}
        </SimpleGrid>
      )}
    </VStack>
  );
}
